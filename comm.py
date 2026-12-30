from paramiko.client import SSHClient
import asyncio
import socket
import logging
import re


REQUEST_TIMEOUT = 15


class UserLeft(Exception):
    pass


class OperatorRequired(Exception):
    pass


class Communicator:
    def __init__(self):
        self.client = SSHClient()

        self.async_events = {}
        self.outgoing = asyncio.Queue(maxsize=256)
        self.stopped = asyncio.Event()


    def send(self, data):
        if self.stopped.is_set():
            return
        try:
            self.outgoing.put_nowait(data)
        except asyncio.QueueFull:
            logging.warning("SSH send queue full")
            self.stopped.set()


    async def write_messages(self):
        loop = asyncio.get_running_loop()

        def write(data):
            if not self.stopped.is_set():
                self.chan.sendall(data)

        while not self.stopped.is_set():
            data = await self.outgoing.get()
            await asyncio.wait_for(loop.run_in_executor(None, write, data), REQUEST_TIMEOUT)


    async def run_async_event(self, key):
        if self.stopped.is_set():
            raise ConnectionError("SSH session stopped")
        if key not in self.async_events:
            ev = asyncio.Event()
            holder = {}
            self.async_events[key] = (ev, holder)
            # One /names reply ends each lookup, even when the user has left.
            command = "" if key == "/names" else key + "\r\n"
            self.send(command + "/names\r\n")
        else:
            ev, holder = self.async_events[key]
        try:
            await asyncio.wait_for(ev.wait(), REQUEST_TIMEOUT)
        except asyncio.TimeoutError:
            self.stopped.set()
            raise
        if "data" not in holder:
            raise UserLeft(key)
        return holder["data"]


    async def whois(self, username):
        return await self.run_async_event(f"/whois {username}")


    async def names(self):
        return await self.run_async_event("/names")


    def __on_info_block(self, info):
        if not self.async_events:
            return
        pending = next(iter(self.async_events))
        ev, holder = self.async_events[pending]
        if info.startswith("name: "):
            # whois
            data = {}
            for line in info.split("\n"):
                key, value = line.split(": ", 1)
                data[key] = value
            name = data["name"].lstrip("@? ")
            if pending == "/whois " + name:
                if "ip" not in data:
                    raise OperatorRequired("/whois returned no IP")
                holder["data"] = data
        elif re.match(r"^\d+ connected: ", info):
            if pending == "/names":
                holder["data"] = info.split(": ", 1)[1].split(", ")
            del self.async_events[pending]
            ev.set()


    def connect(self):
        self.client.load_system_host_keys()
        host = "localhost" if socket.gethostname() == "habra.chat" else "habra.chat"
        self.client.connect(host, username="NickServ", timeout=REQUEST_TIMEOUT,
                            banner_timeout=REQUEST_TIMEOUT, auth_timeout=REQUEST_TIMEOUT)
        if self.stopped.is_set():
            self.client.close()
            return
        self.chan = self.client.invoke_shell()
        self.chan.settimeout(REQUEST_TIMEOUT)
        stdin = self.chan.makefile("r")

        self.chan.sendall("/theme mono\r\n")
        line = ""
        while "-> Set theme: mono" not in line:
            line = stdin.readline()
            if not line:
                raise EOFError("SSH closed before theme confirmation")
        self.chan.settimeout(None)
        self.stdin = stdin


    def __blocking_generator(self):
        for line in self.stdin:
            if "\x1b[K" in line:
                line = line[line.rindex("\x1b[K") + 3:]
            line = line.rstrip("\r\n")
            yield line


    async def run(self):
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(loop.run_in_executor(None, self.connect), 60)
            init = asyncio.create_task(self.init())
            tasks = [asyncio.create_task(self.serve()), init, asyncio.create_task(self.write_messages()),
                     asyncio.create_task(self.stopped.wait())]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if done == {init}:
                init.result()
                done, _ = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            # Report a server rejection even if a write failed at the same time.
            await asyncio.gather(*(task for task in tasks if task in done))
        finally:
            self.stopped.set()
            self.client.close()
            self.async_events.clear()


    async def handle(self, callback, *args):
        try:
            await callback(*args)
        except UserLeft:
            pass
        except asyncio.TimeoutError:
            logging.warning("NickServ request timed out")


    async def serve(self):
        loop = asyncio.get_running_loop()
        iterator = self.__blocking_generator()

        def do_next():
            try:
                return iterator.__next__()
            except StopIteration:
                return None

        current_info_block = ""

        while not self.stopped.is_set():
            line = await loop.run_in_executor(None, do_next)
            if line is None:
                break

            if line.endswith("\x1b[0m"):
                line = line[:-4]

            if line.startswith(" > "):
                # Contents of information block
                current_info_block += "\n" + line[3:]
                continue
            elif current_info_block:
                self.__on_info_block(current_info_block)
                current_info_block = ""

            if line.startswith("-> Removed op by ") or line == "-> Message rejected: Rate limiting is in effect.":
                raise OperatorRequired(line[3:])
            elif line.startswith(" * "):
                # Event
                loop.create_task(self.handle(self.on_event, line))
            elif line.startswith("-> "):
                # Start of information block
                current_info_block = line[3:]
                if re.match(r"^\d+ connected: ", current_info_block):
                    self.__on_info_block(current_info_block)
                    current_info_block = ""
            elif line.startswith("** "):
                # Emote
                pass
            elif line.startswith("[NickServ] "):
                # Message from self
                pass
            elif ": " in line:
                username, message = line.split(": ", 1)
                loop.create_task(self.handle(self.on_message, username, message))


    async def on_event(self, line):
        pass


    async def on_message(self, username, message):
        pass
