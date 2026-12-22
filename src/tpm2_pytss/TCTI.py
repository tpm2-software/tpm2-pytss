# SPDX-License-Identifier: BSD-2

"""Python implementation of the TPM Command Transmission Interface."""

import os
from typing import Optional, Tuple, Union

from .constants import TSS2_RC
from .TSS2_Exception import TSS2_Exception


class PollData:
    """OS-specific polling information returned by a TCTI."""

    def __init__(self, fd: int = -1, events: int = -1):
        self._fd = fd
        self._events = events

    @property
    def fd(self) -> int:
        return self._fd

    @property
    def handle(self) -> int:
        return self._fd

    @property
    def events(self) -> int:
        if os.name != "posix":
            raise NotImplementedError(
                f"Non POSIX os detected, pollin events not supported, got: {os.name}"
            )
        return self._events


class _NullTransport:
    def close(self):
        pass


class _PyTCTITransport:
    def __init__(self, owner):
        self.owner = owner

    def transmit(self, command):
        return self.owner.do_transmit(bytes(command))

    def receive(self, _size=4096, timeout=-1):
        response = self.owner.do_receive(timeout)
        if len(response) > self.owner._max_size:
            raise TSS2_Exception(TSS2_RC.TCTI_RC_INSUFFICIENT_BUFFER)
        return response

    def close(self):
        return self.owner.do_finalize()

    def cancel(self):
        return self.owner.do_cancel()

    def poll_handles(self):
        handles = self.owner.do_get_poll_handles() or ()
        return tuple((handle.fd, handle.events) for handle in handles)

    def set_locality(self, locality):
        return self.owner.do_set_locality(locality)

    def make_sticky(self, handle, sticky):
        return self.owner.do_make_sticky(handle, sticky)


class TCTI:
    """A Python TCTI backed by a transport object."""

    def __init__(
        self,
        transport=None,
        version=2,
        magic=int.from_bytes(b"PYTCTI\x00\x00", "big"),
    ):
        if transport is None:
            transport = _NullTransport()

        self._version = version
        self._magic = magic
        self._transport = transport

    @property
    def magic(self) -> bytes:
        length = getattr(self, "_magic_len", 8)
        return self._magic.to_bytes(length, "big")

    @property
    def version(self) -> int:
        return self._version

    @staticmethod
    def _unsupported():
        raise TSS2_Exception(TSS2_RC.TCTI_RC_NOT_IMPLEMENTED)

    def _invoke(self, operation, *args):
        callback = getattr(self._transport, operation, None)
        if callback is None:
            return self._unsupported()
        return callback(*args)

    def transmit(self, command: bytes) -> None:
        self._invoke("transmit", command)

    def receive(self, size: int = 4096, timeout: int = -1) -> bytes:
        if size < 0:
            size = 4096
        return self._invoke("receive", size, timeout)

    def finalize(self):
        self._invoke("close")

    close = finalize

    def cancel(self) -> None:
        self._invoke("cancel")

    def get_poll_handles(self) -> Tuple[PollData, ...]:
        handles = self._invoke("poll_handles")
        return tuple(PollData(fd, events) for fd, events in handles)

    def set_locality(self, locality: int) -> None:
        self._invoke("set_locality", locality)

    def make_sticky(self, handle: int, sticky: Union[bool, int]) -> int:
        if self._version != 2:
            self._unsupported()
        result = self._invoke("make_sticky", handle, bool(sticky))
        return handle if result is None else result

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.finalize()


class PyTCTI(TCTI):
    """Base class for implementing a TCTI entirely in Python."""

    def __init__(self, max_size: int = 4096, magic: bytes = b"PYTCTI\x00\x00"):
        if len(magic) > 8:
            raise ValueError(f"Expected magic to be at most 8 bytes, got: {len(magic)}")
        self._max_size = max_size
        self._magic_len = len(magic)
        super().__init__(transport=_PyTCTITransport(self))
        value = int.from_bytes(magic, "big")
        self._magic = value

    def do_transmit(self, command: bytes) -> None:
        raise NotImplementedError("Subclass needs to implement do_transmit")

    def do_receive(self, timeout: int) -> bytes:
        raise NotImplementedError("Subclass needs to implement do_receive")

    def do_cancel(self) -> None:
        pass

    def do_get_poll_handles(self) -> Optional[Tuple[PollData, ...]]:
        return None

    def do_set_locality(self, locality: int) -> None:
        pass

    def do_make_sticky(self, handle: int, is_sticky: bool) -> None:
        pass

    def do_finalize(self) -> None:
        pass
