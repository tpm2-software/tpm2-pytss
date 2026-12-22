# SPDX-License-Identifier: BSD-2

from .TCTI import TCTI
from .internal.tcti import create_transport, is_supported


class TCTILdr(TCTI):
    def __init__(self, name=None, conf=None):
        if name is None:
            name = b""
        elif isinstance(name, str):
            name = name.encode()

        if conf is None:
            conf = b""
        elif isinstance(conf, str):
            conf = conf.encode()

        if not isinstance(name, bytes):
            raise TypeError(f"name must be of type bytes, got {type(name)}")

        if not isinstance(conf, bytes):
            raise TypeError(f"conf must be of type bytes, got {type(conf)}")

        transport = None
        if name:
            transport = create_transport(name.decode(), conf.decode() if conf else None)

        if transport is None:
            raise RuntimeError(
                "a device, swtpm, or mssim TCTI is required by the Python implementation"
            )
        super().__init__(transport=transport)
        self._name = name.decode()
        self._conf = conf.decode() if conf else ""

    @classmethod
    def parse(cls, tcti_name_conf: str):
        name, separator, conf = tcti_name_conf.partition(":")
        conf = conf if separator else None
        return cls(name, conf)

    @property
    def name(self):
        return self._name

    @property
    def conf(self):
        return self._conf

    @property
    def name_conf(self):
        return f"{self.name}:{self.conf}" if self.conf else self.name

    def __str__(self):
        return self.name_conf

    @staticmethod
    def is_available(name=None) -> bool:
        """Lookup the TCTI and return its availability

        Returns:
           True if the interface is available
        """
        return name is None or is_supported(name)
