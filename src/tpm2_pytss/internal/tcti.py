# SPDX-License-Identifier: BSD-2-Clause
"""Pure Python TPM command transports.

The classes here intentionally deal only in TPM command / response byte
strings. They are independent of native TSS libraries, which makes them
suitable for the Python ESAPI implementation as well as the public TCTI API.
"""

from __future__ import annotations

import os
import select
import socket
import struct

from ..constants import TSS2_RC
from ..TSS2_Exception import TSS2_Exception


_TPM_HEADER = struct.Struct(">HII")


def _error(rc):
    return TSS2_Exception(rc)


def _parse_command(command: bytes) -> bytes:
    command = bytes(command)
    if len(command) < _TPM_HEADER.size:
        raise _error(TSS2_RC.TCTI_RC_BAD_VALUE)
    _, size, _ = _TPM_HEADER.unpack_from(command)
    if size != len(command):
        raise _error(TSS2_RC.TCTI_RC_BAD_VALUE)
    return command


def _configuration(conf):
    values = {}
    if not conf:
        return values
    for item in conf.split(","):
        if "=" not in item:
            raise _error(TSS2_RC.TCTI_RC_BAD_VALUE)
        key, value = item.split("=", 1)
        if not key or not value or key in values:
            raise _error(TSS2_RC.TCTI_RC_BAD_VALUE)
        values[key] = value
    return values


def _socket(conf, control=False):
    values = _configuration(conf)
    unknown = set(values).difference(("host", "port", "path"))
    if unknown:
        raise _error(TSS2_RC.TCTI_RC_BAD_VALUE)
    path = values.get("path")
    try:
        if path:
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            # Simulator Unix sockets conventionally append .ctrl for control.
            connection.connect(path + (".ctrl" if control else ""))
        else:
            host = values.get("host", "localhost")
            port = int(values.get("port", "2321")) + int(control)
            if not 0 < port <= 65535:
                raise ValueError
            connection = socket.create_connection((host, port))
    except (OSError, ValueError) as exc:
        raise _error(TSS2_RC.TCTI_RC_IO_ERROR) from exc
    return connection


def _recv_exact(connection, size, timeout=-1):
    old_timeout = connection.gettimeout()
    connection.settimeout(None if timeout is None or timeout < 0 else timeout / 1000)
    result = bytearray()
    try:
        while len(result) < size:
            block = connection.recv(size - len(result))
            if not block:
                raise _error(TSS2_RC.TCTI_RC_IO_ERROR)
            result.extend(block)
    except TimeoutError as exc:
        raise _error(TSS2_RC.TCTI_RC_TRY_AGAIN) from exc
    except OSError as exc:
        raise _error(TSS2_RC.TCTI_RC_IO_ERROR) from exc
    finally:
        connection.settimeout(old_timeout)
    return bytes(result)


class Transport:
    """Stateful byte transport implementing the TCTI sequencing rules."""

    name = "python"

    def __init__(self):
        self.locality = 0
        self._awaiting_response = False
        self._closed = False

    def _before_transmit(self, command):
        if self._closed:
            raise _error(TSS2_RC.TCTI_RC_BAD_CONTEXT)
        if self._awaiting_response:
            raise _error(TSS2_RC.TCTI_RC_BAD_SEQUENCE)
        return _parse_command(command)

    def _before_receive(self):
        if self._closed:
            raise _error(TSS2_RC.TCTI_RC_BAD_CONTEXT)
        if not self._awaiting_response:
            raise _error(TSS2_RC.TCTI_RC_BAD_SEQUENCE)

    def cancel(self):
        raise _error(TSS2_RC.TCTI_RC_NOT_IMPLEMENTED)

    def poll_handles(self):
        raise _error(TSS2_RC.TCTI_RC_NOT_IMPLEMENTED)

    def set_locality(self, locality):
        if self._awaiting_response:
            raise _error(TSS2_RC.TCTI_RC_BAD_SEQUENCE)
        self.locality = int(locality)

    def make_sticky(self, handle, sticky):
        raise _error(TSS2_RC.TCTI_RC_NOT_IMPLEMENTED)

    def close(self):
        self._closed = True


class SwtpmTransport(Transport):
    name = "swtpm"
    _SET_LOCALITY = 5

    def __init__(self, conf=None):
        super().__init__()
        self.conf = conf or ""
        self._connection = None

    def transmit(self, command):
        command = self._before_transmit(command)
        self._connection = _socket(self.conf)
        try:
            self._connection.sendall(command)
        except OSError as exc:
            self._connection.close()
            self._connection = None
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR) from exc
        self._awaiting_response = True

    def receive(self, size=4096, timeout=-1):
        self._before_receive()
        try:
            header = _recv_exact(self._connection, _TPM_HEADER.size, timeout)
            _, response_size, _ = _TPM_HEADER.unpack(header)
            if response_size < _TPM_HEADER.size:
                raise _error(TSS2_RC.TCTI_RC_MALFORMED_RESPONSE)
            if response_size > size:
                raise _error(TSS2_RC.TCTI_RC_INSUFFICIENT_BUFFER)
            return header + _recv_exact(
                self._connection, response_size - len(header), timeout
            )
        finally:
            if self._connection is not None:
                self._connection.close()
                self._connection = None
            self._awaiting_response = False

    def _control(self, command, payload=b""):
        connection = _socket(self.conf, control=True)
        try:
            connection.sendall(struct.pack(">I", command) + payload)
            response = _recv_exact(connection, 4)
        finally:
            connection.close()
        if struct.unpack(">I", response)[0]:
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR)

    def set_locality(self, locality):
        super().set_locality(locality)
        self._control(self._SET_LOCALITY, bytes((self.locality,)))

    def close(self):
        if self._connection is not None:
            self._connection.close()
            self._connection = None
        super().close()


class MssimTransport(Transport):
    name = "mssim"

    _POWER_ON = 1
    _TPM_SEND_COMMAND = 8
    _CANCEL_ON = 9
    _CANCEL_OFF = 10
    _NV_ON = 11
    _SESSION_END = 20

    def __init__(self, conf=None):
        super().__init__()
        self.conf = conf or ""
        self._connection = _socket(self.conf)
        self._platform = _socket(self.conf, control=True)
        self._cancelled = False
        self._platform_command(self._POWER_ON)
        self._platform_command(self._NV_ON)

    def _platform_command(self, command):
        try:
            self._platform.sendall(struct.pack(">I", command))
            response = _recv_exact(self._platform, 4)
        except OSError as exc:
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR) from exc
        if struct.unpack(">I", response)[0]:
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR)

    def transmit(self, command):
        command = self._before_transmit(command)
        prefix = struct.pack(
            ">IBI", self._TPM_SEND_COMMAND, self.locality, len(command)
        )
        try:
            self._connection.sendall(prefix + command)
        except OSError as exc:
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR) from exc
        self._awaiting_response = True

    def receive(self, size=4096, timeout=-1):
        self._before_receive()
        try:
            response_size = struct.unpack(
                ">I", _recv_exact(self._connection, 4, timeout)
            )[0]
            if response_size < _TPM_HEADER.size:
                raise _error(TSS2_RC.TCTI_RC_MALFORMED_RESPONSE)
            if response_size > size:
                raise _error(TSS2_RC.TCTI_RC_INSUFFICIENT_BUFFER)
            response = _recv_exact(self._connection, response_size, timeout)
            _recv_exact(self._connection, 4, timeout)
            if self._cancelled:
                self._platform_command(self._CANCEL_OFF)
                self._cancelled = False
            return response
        finally:
            self._awaiting_response = False

    def cancel(self):
        self._before_receive()
        self._platform_command(self._CANCEL_ON)
        self._cancelled = True

    def poll_handles(self):
        return ((self._connection.fileno(), select.POLLIN | select.POLLOUT),)

    def close(self):
        if self._closed:
            return
        for connection in (self._platform, self._connection):
            try:
                connection.sendall(struct.pack(">I", self._SESSION_END))
            except OSError:
                pass
            connection.close()
        super().close()


class DeviceTransport(Transport):
    name = "device"

    def __init__(self, conf=None):
        super().__init__()
        self.conf = conf or "/dev/tpmrm0"
        try:
            self._fd = os.open(self.conf, os.O_RDWR)
        except OSError as exc:
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR) from exc

    def transmit(self, command):
        command = self._before_transmit(command)
        try:
            written = os.write(self._fd, command)
        except OSError as exc:
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR) from exc
        if written != len(command):
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR)
        self._awaiting_response = True

    def receive(self, size=4096, timeout=-1):
        self._before_receive()
        try:
            if timeout is not None and timeout >= 0:
                ready, _, _ = select.select([self._fd], [], [], timeout / 1000)
                if not ready:
                    raise _error(TSS2_RC.TCTI_RC_TRY_AGAIN)
            response = os.read(self._fd, size)
        except OSError as exc:
            raise _error(TSS2_RC.TCTI_RC_IO_ERROR) from exc
        finally:
            self._awaiting_response = False
        if len(response) < _TPM_HEADER.size:
            raise _error(TSS2_RC.TCTI_RC_MALFORMED_RESPONSE)
        return response

    def poll_handles(self):
        return ((self._fd, select.POLLIN | select.POLLOUT),)

    def close(self):
        if not self._closed:
            os.close(self._fd)
        super().close()


_TRANSPORTS = {
    "swtpm": SwtpmTransport,
    "mssim": MssimTransport,
    "device": DeviceTransport,
}


def _normalize_name(name):
    normalized = (name or "").lower()
    for suffix in (".so.0", ".so"):
        if normalized.endswith(suffix):
            normalized = normalized[: -len(suffix)]
            break
    return normalized.removeprefix("libtss2-tcti-")


def create_transport(name, conf=None):
    """Create a pure transport using TCTI loader-compatible names."""

    try:
        implementation = _TRANSPORTS[_normalize_name(name)]
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError(f"unsupported TCTI: {name}") from exc
    return implementation(conf)


def is_supported(name):
    try:
        return _normalize_name(name) in _TRANSPORTS
    except (AttributeError, TypeError):
        return False
