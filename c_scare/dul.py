# SPDX-License-Identifier: GPL-2.0-only
"""Bounded DICOM Upper Layer stream transport.

This module owns TCP framing, read deadlines, receive limits, and the Scapy
``StreamSocket`` adapter. Packet and field definitions remain in
``scapy_dicom``; the transport imports its base ``DICOM`` packet lazily to
avoid coupling declarative wire definitions to socket policy.
"""

import socket
import struct
import time
from typing import Any, Optional

from scapy.config import conf
from scapy.packet import Packet
from scapy.supersocket import StreamSocket

__all__ = [
    'DICOMSocket',
    'read_dul_pdu',
    'DULPDUTooLarge',
    'PDU_HEADER_LEN',
    'DEFAULT_MAX_PDU_BODY_LENGTH',
]


PDU_HEADER_LEN = 6
DEFAULT_MAX_PDU_BODY_LENGTH = 64 * 1024 * 1024


class DULPDUTooLarge(ValueError):
    """A peer declared a PDU body above the configured receive ceiling."""

    def __init__(self, declared_length: int, maximum_length: int,
                 header: bytes):
        self.declared_length = declared_length
        self.maximum_length = maximum_length
        self.header = header
        super().__init__(
            f'DUL PDU body length {declared_length} exceeds receive limit '
            f'{maximum_length}')


def read_dul_pdu(sock, timeout=None,
                 max_body_length=DEFAULT_MAX_PDU_BODY_LENGTH):
    # type: (socket.socket, Optional[float], Optional[int]) -> bytes
    """Read exactly one bounded DICOM UL PDU from a stream socket.

    ``timeout`` is one total monotonic deadline. A clean EOF before the header
    or a timeout returns ``b''``; a truncated body returns the bytes received;
    and an oversized declaration raises :class:`DULPDUTooLarge` before body
    bytes are read. The socket's prior timeout is restored before returning.
    """
    if max_body_length is not None and max_body_length < 0:
        raise ValueError('max_body_length must be non-negative or None')

    previous_timeout = None
    restore_timeout = False
    try:
        previous_timeout = sock.gettimeout()
        restore_timeout = True
    except (AttributeError, OSError):
        pass

    deadline = None if timeout is None else time.monotonic() + timeout

    def _recv(size):
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout
            sock.settimeout(remaining)
        return sock.recv(size)

    try:
        header = b''
        while len(header) < PDU_HEADER_LEN:
            chunk = _recv(PDU_HEADER_LEN - len(header))
            if not chunk:
                return b''
            header += chunk
        length = struct.unpack('!I', header[2:6])[0]
        if max_body_length is not None and length > max_body_length:
            raise DULPDUTooLarge(length, max_body_length, header)
        body = b''
        while len(body) < length:
            chunk = _recv(min(65536, length - len(body)))
            if not chunk:
                break
            body += chunk
        return header + body
    except socket.timeout:
        return b''
    except OSError:
        return b''
    finally:
        if restore_timeout:
            try:
                sock.settimeout(previous_timeout)
            except OSError:
                pass


class DICOMSocket(StreamSocket):
    """Scapy stream socket that reads and dissects one bounded DUL PDU."""

    desc = 'DICOM Upper Layer stream socket'

    def __init__(self, sock, basecls=None):
        # type: (socket.socket, Optional[type]) -> None
        if basecls is None:
            from .scapy_dicom import DICOM
            basecls = DICOM
        super(DICOMSocket, self).__init__(sock, basecls=basecls)
        self._read_timeout = sock.gettimeout()

    @classmethod
    def connect(cls, host, port=104, timeout=None, basecls=None):
        # type: (str, int, Optional[float], Optional[type]) -> DICOMSocket
        sock = socket.create_connection((host, port), timeout=timeout)
        return cls(sock, basecls=basecls)

    def recv_pdu(self, timeout=None):
        # type: (Optional[float]) -> bytes
        """Read one whole PDU as raw bytes; do not mix with other readers."""
        effective_timeout = self._read_timeout if timeout is None else timeout
        return read_dul_pdu(self.ins, timeout=effective_timeout)

    def recv(self, x=None, **kwargs):
        # type: (Optional[int], **Any) -> Optional[Packet]
        """Read and dissect exactly one bounded DICOM UL PDU."""
        timeout = kwargs.pop('timeout', None)
        data = self.recv_pdu(timeout=timeout)
        if not data:
            return None
        try:
            return self.basecls(data, **kwargs)
        except KeyboardInterrupt:
            raise
        except Exception:
            if conf.debug_dissector:
                raise
            return conf.raw_layer(data)

    def send_raw(self, data):
        # type: (bytes) -> None
        """Send deliberately malformed PDU bytes without packet encoding."""
        self.ins.sendall(data)