# SPDX-License-Identifier: BSD-2
"""
The types module contains types for each of the corresponding TPM types from the following TCG specifications:

- https://trustedcomputinggroup.org/resource/tpm-library-specification/. See Part 2 "Structures".
- https://trustedcomputinggroup.org/resource/tss-overview-common-structures-specification

The classes contained within can be initialized based on named argument value pairs or dictionaries
of key-value objects where the keys are the names of the associated type.

"""

from tpm2_pytss.internal.crypto import (
    _calculate_sym_unique,
    _get_digest_size,
    _public_from_encoding,
    _private_from_encoding,
    _public_to_pem,
    _getname,
    _verify_signature,
    _get_signature_bytes,
    private_to_key,
)
from tpm2_pytss.internal.mu import marshal as _marshal, unmarshal as _unmarshal
from tpm2_pytss.internal.utils import (
    _TPM2_TOOLS_MAGIC,
    _TPM2_TOOLS_SESSION_VERSION,
    _TPM2_TOOLS_VERSION,
)
import tpm2_pytss.constants as constants  # lgtm [py/import-and-import-from]
from tpm2_pytss.constants import (
    TPMA_OBJECT,
    TPM2_ALG,
    TPM2_ECC_CURVE,
    TPM2_SE,
    TPM2_HR,
    TPM_INT_MU,
)
from typing import Union, Tuple, Optional
import ctypes

import binascii
import secrets

from cryptography.hazmat.primitives import serialization


_TPM2_NUM_PCR_BANKS = 16
_TPM2_PCR_LAST = constants.TPM2_MAX.PCRS - 1


class ParserAttributeError(Exception):
    """Exception ocurred when when parsing."""


class TPM2_HANDLE(int, TPM_INT_MU):
    """A handle to a TPM address"""

    _ctype_ = ctypes.c_uint32


class TPM_BASE_OBJECT:
    """Public marker shared by TPM structures and unions."""


def _copy_storage(destination, source):
    if not isinstance(source, TPM_BASE_OBJECT):
        raise TypeError(f"expected a TPM object, got {type(source)}")
    if ctypes.sizeof(destination) != ctypes.sizeof(source):
        raise TypeError(
            f"Cannot assign type {type(source)} to type {type(destination)}"
        )
    ctypes.memmove(
        ctypes.addressof(destination),
        ctypes.addressof(source),
        ctypes.sizeof(destination),
    )


def _set_array(array, value):
    element_type = type(array)._type_
    if element_type is ctypes.c_ubyte:
        if isinstance(value, str):
            value = value.encode()
        data = bytes(value)
        if len(data) > len(array):
            raise ValueError(
                f"initializer of {len(data)} bytes exceeds capacity {len(array)}"
            )
        array[:] = b"\x00" * len(array)
        array[: len(data)] = data
        return

    values = list(value)
    if len(values) > len(array):
        raise ValueError(
            f"initializer of {len(values)} items exceeds capacity {len(array)}"
        )
    for index, item in enumerate(values):
        if isinstance(array[index], TPM_BASE_OBJECT):
            if not isinstance(item, TPM_BASE_OBJECT):
                item = (
                    element_type(**item)
                    if isinstance(item, dict)
                    else element_type(item)
                )
            _copy_storage(array[index], item)
        else:
            array[index] = int(item)


class _TPMField:
    """A public TPM field backed by a concrete ``ctypes`` field."""

    __slots__ = (
        "name",
        "ctype",
        "empty_selectors",
        "public_type",
        "length_from",
        "selector_from",
        "selectors",
        "readonly",
        "size_from",
        "_storage",
    )

    def __init__(
        self,
        name,
        ctype,
        *,
        empty_selectors=(),
        public_type=None,
        length_from=None,
        selector_from=None,
        selectors=(),
        readonly=False,
        size_from=None,
    ):
        self.name = name
        self.ctype = ctype
        self.empty_selectors = frozenset(empty_selectors)
        self.public_type = public_type
        self.length_from = length_from
        self.selector_from = selector_from
        self.selectors = frozenset(selectors)
        self.readonly = readonly
        self.size_from = size_from
        self._storage = None

    def bind(self, owner):
        self._storage = getattr(owner, self.name)
        setattr(owner, self.name, self)

    def raw_get(self, instance):
        return self._storage.__get__(instance, type(instance))

    def raw_set(self, instance, value):
        self._storage.__set__(instance, value)

    def __get__(self, instance, owner=None):
        if instance is None:
            return self
        value = self.raw_get(instance)
        if self.size_from is not None:
            size = int(getattr(instance, self.size_from))
            return memoryview(value).cast("B")[:size]
        if self.public_type is not None:
            return self.public_type(value)
        return value

    def __set__(self, instance, value):
        self.assign(instance, value)

    def assign(self, instance, value, *, internal=False):
        if self.readonly and not internal:
            raise AttributeError(f"{self.name} is read only")

        if issubclass(self.ctype, ctypes.Array):
            if self.size_from is not None and isinstance(value, str):
                value = value.encode()
            _set_array(self.raw_get(instance), value)
            if self.size_from is not None and not internal:
                size_field = getattr(type(instance), self.size_from)
                size_field.raw_set(instance, len(value))
            return

        if issubclass(self.ctype, (ctypes.Structure, ctypes.Union)):
            if isinstance(value, dict):
                value = self.ctype(**value)
            elif issubclass(self.ctype, TPM2B_SIMPLE_OBJECT) and isinstance(
                value, (str, bytes, bytearray, memoryview)
            ):
                value = self.ctype(value)
            if not isinstance(value, TPM_BASE_OBJECT):
                raise TypeError(
                    f"expected {self.ctype.__name__} for "
                    f"{type(instance).__name__}.{self.name}"
                )
            _copy_storage(self.raw_get(instance), value)
            return

        if not isinstance(value, int):
            raise TypeError(
                f"expected an integer for {type(instance).__name__}.{self.name}, "
                f"got {type(value)}"
            )
        self.raw_set(instance, int(value))


class _TPMValue(TPM_BASE_OBJECT):
    """Private implementation shared by the public ctypes base classes."""

    _tpm_fields_ = ()

    @classmethod
    def _define_fields(cls, *fields):
        cls._fields_ = [(field.name, field.ctype) for field in fields]
        for field in fields:
            field.bind(cls)
        cls._tpm_fields_ = fields

    @classmethod
    def _value_field(cls):
        ignored = {"size", "count"}
        return next(
            (field.name for field in cls._tpm_fields_ if field.name not in ignored),
            None,
        )

    @classmethod
    def _payload_field(cls):
        return cls._tpm_fields_[1] if len(cls._tpm_fields_) == 2 else None

    def _raw_field(self, name):
        field = getattr(type(self), name)
        if not isinstance(field, _TPMField):
            raise AttributeError(name)
        return field.raw_get(self)

    def __init__(self, _initial=None, **kwargs):
        if isinstance(_initial, type(self)):
            _copy_storage(self, _initial)
            if kwargs:
                raise RuntimeError("Ambiguous call with a copy value and keywords")
            return
        if isinstance(_initial, dict):
            if kwargs:
                raise RuntimeError("Ambiguous call with a dictionary and keywords")
            kwargs = _initial
            _initial = None
        if _initial is not None:
            field_name = type(self)._value_field()
            if field_name is None or kwargs:
                raise RuntimeError(
                    f"Ambiguous call, try using a named field for {type(self).__name__}"
                )
            kwargs[field_name] = _initial

        field_names = {field.name for field in type(self)._tpm_fields_}
        for key, item in kwargs.items():
            if key not in field_names:
                raise AttributeError(
                    f"{type(self).__name__} has no field by the name of {key}"
                )
            setattr(self, key, item)


class TPM_OBJECT(_TPMValue, ctypes.Structure):
    """Base class struct types, not suitable for direct instantiation."""

    def marshal(self):
        """Marshal instance into bytes.

        Returns:
            Returns the marshaled type as bytes.
        """
        return _marshal(self, type(self))

    @classmethod
    def unmarshal(cls, buf):
        """Unmarshal bytes into type instance.

        Args:
            buf (bytes): The bytes to be unmarshaled.

        Returns:
            Returns an instance of the current type and the number of bytes consumed.
        """
        if isinstance(buf, TPM2B_SIMPLE_OBJECT):
            buf = bytes(buf)
        return _unmarshal(buf, cls)

    def __eq__(self, other: "TPM_OBJECT") -> bool:
        if not isinstance(other, self.__class__):
            return False
        self_bytes = self.marshal()
        other_bytes = other.marshal()
        return self_bytes == other_bytes


class TPM2B_SIMPLE_OBJECT(TPM_OBJECT):
    """Abstract Base class for all TPM2B Simple Objects. A Simple object contains only
    a size and byte buffer fields. Passing None constructs an empty buffer. This is
    not suitable for direct instantiation."""

    @classmethod
    def _get_bytefield(cls):
        return cls._payload_field().name

    def __len__(self):
        return self.size

    def __getitem__(self, index):
        _bytefield = type(self)._get_bytefield()
        buf = getattr(self, _bytefield)
        if isinstance(index, int):
            if index >= self.size:
                raise IndexError("out of range")
            return buf[index]
        if isinstance(index, slice):
            return buf[index]
        raise TypeError("index must an int or a slice")

    def __bytes__(self):
        _bytefield = type(self)._get_bytefield()
        buf = getattr(self, _bytefield)
        return bytes(buf)

    def __str__(self) -> str:
        """Returns a hex string representation of the underlying buffer.

        This is the same as:

        .. code-block:: python

            bytes(tpm2b_type).hex()

        Returns (str):
            A hex encoded string of the buffer.
        """
        b = self.__bytes__()
        return binascii.hexlify(b).decode()

    def __eq__(self, value):
        b = self.__bytes__()
        return b == value


class TPML_Iterator(object):
    """Iterator class for iterating over TPML data types.

    This class is used in enumerated for loops, such as:
    .. code-block:: python

    for alg in TPML_ALG:
       do_something(alg)
    """

    def __init__(self, tpml):
        self._tpml = tpml
        self._index = 0

    def __iter__(self):
        return self

    def __next__(self):

        if self._index > self._tpml.count - 1:
            raise StopIteration

        x = self._tpml[self._index]
        self._index = self._index + 1
        return x


class TPML_OBJECT(TPM_OBJECT):
    """Abstract Base class for all TPML Objects. A TPML object is an object that
    contains a list of objects. This is not suitable for direct instantiation."""

    _element_type_ = None

    def __init__(self, _initial=None, **kwargs):
        if isinstance(_initial, type(self)):
            super().__init__(_initial)
            if kwargs:
                raise RuntimeError("Ambiguous call with a copy value and keywords")
            return
        if isinstance(_initial, dict):
            if kwargs:
                raise RuntimeError("Ambiguous call with a dictionary and keywords")
            kwargs = _initial
            _initial = None
        field_name = type(self)._payload_field().name
        if _initial is not None:
            if kwargs:
                raise RuntimeError(
                    f"Ambiguous call, try using key {field_name} in parameters"
                )
            kwargs[field_name] = _initial
        super().__init__()
        if not kwargs:
            return
        if len(kwargs) != 1 or field_name not in kwargs:
            bad = next(iter(kwargs))
            raise AttributeError(
                f"{type(self).__name__} has no field by the name of {bad}"
            )
        values = kwargs[field_name]
        if isinstance(values, TPM_OBJECT):
            values = [values]
        if not isinstance(values, (list, tuple)):
            raise TypeError(
                "Expected initializer for TPML data types to be a list or tuple"
            )
        array = self._raw_field(field_name)
        _set_array(array, values)
        type(self).count.raw_set(self, len(values))

    def __getitem__(self, item):
        item_was_int = isinstance(item, int)
        try:
            return object.__getitem__(self, item)
        except AttributeError:
            pass

        if not isinstance(item, (int, slice)):
            raise TypeError(
                f"list indices must be integers or slices, not {type(item)}"
            )

        field_name = type(self)._payload_field().name
        value_list = self._raw_field(field_name)
        if item_was_int:
            if item < 0:
                item += len(self)
            if item < 0 or item >= len(self):
                raise IndexError("list index out of range")
            values = [value_list[item]]
        else:
            values = value_list[slice(*item.indices(len(self)))]

        element_type = type(self)._element_type_
        if isinstance(element_type, type) and issubclass(element_type, int):
            values = [element_type(x) for x in values]

        if values and isinstance(values[0], TPM2B_SIMPLE_OBJECT):
            values = [bytes(x) for x in values]
        return values[0] if item_was_int else values

    def __len__(self):

        return self.count

    def __setitem__(self, key, value):

        if not isinstance(key, (int, slice)):
            raise TypeError(f"list indices must be integers or slices, not {type(key)}")

        if isinstance(key, int) and not isinstance(value, (TPM_OBJECT, int)):
            raise TypeError(
                f"expected value to be TPM_OBJECT or integer not {type(value)}"
            )

        field_name = type(self)._payload_field().name
        value_list = self._raw_field(field_name)

        # make everything looks like slice
        if isinstance(key, int):
            key = slice(key, key + 1, 1)
            value = [value]
        elif key.step is None:
            key = slice(key.start, key.stop, 1)

        r = range(key.start, key.stop, key.step)
        if len(r) != len(value):
            raise ValueError("Expected {len(r)} items to unpack, got: {len(value)}")

        for value_offset, array_offset in enumerate(r):
            x = value[value_offset]
            if isinstance(value_list[array_offset], TPM_BASE_OBJECT):
                if not isinstance(x, TPM_BASE_OBJECT):
                    x = type(value_list[array_offset])(x)
                _copy_storage(value_list[array_offset], x)
            else:
                value_list[array_offset] = int(x)

        if key.stop > self.count:
            type(self).count.raw_set(self, key.stop)

    def __iter__(self):
        return TPML_Iterator(self)


class TPMU_OBJECT(_TPMValue, ctypes.Union):
    """Base class for union types, not suitable for direct instantiation."""

    @classmethod
    def _select_field(cls, selector):
        selector = int(selector)
        return next(
            (field for field in cls._tpm_fields_ if selector in field.selectors),
            None,
        )

    def marshal(self, selector: int) -> bytes:
        """Marshal union instance into bytes.

        Args:
            selector (int): The union selector.
        Returns:
            Returns the marshaled type as bytes.
        """
        return _marshal(self, type(self), selector)

    @classmethod
    def unmarshal(cls, selector: int, buf: bytes):
        """Unmarshal bytes into type instance.

        Args:
            selector (int): The union selector.
            buf (bytes): The bytes to be unmarshaled.

        Returns:
            Returns an instance of the current type and the number of bytes consumed.
        """
        if isinstance(buf, TPM2B_SIMPLE_OBJECT):
            buf = bytes(buf)
        return _unmarshal(buf, cls, selector)


class TPMU_PUBLIC_PARMS(TPMU_OBJECT):
    pass


class TPMT_PUBLIC_PARMS(TPM_OBJECT):
    pass


class TPMT_ASYM_SCHEME(TPM_OBJECT):
    pass


class TPM2B_NAME(TPM2B_SIMPLE_OBJECT):
    pass


def _handle_sym_common(objstr, default_mode="null"):

    if objstr is None or len(objstr) == 0:
        objstr = "128"

    bits = objstr[:3]
    expected = ["128", "192", "256"]
    if bits not in expected:
        raise ValueError(f'Expected bits to be one of {expected}, got: "{bits}"')

    bits = int(bits)

    # go past bits
    objstr = objstr[3:]
    if len(objstr) == 0:
        mode = default_mode
    else:
        expected = ["cfb", "cbc", "ofb", "ctr", "ecb"]
        if objstr not in expected:
            raise ValueError(f'Expected mode to be one of {expected}, got: "{objstr}"')
        mode = objstr

    mode = TPM2_ALG.parse(mode)

    return (bits, mode)


class TPMT_SYM_DEF(TPM_OBJECT):
    @classmethod
    def parse(
        cls, alg: str, is_restricted: bool = False, is_rsapss: bool = False
    ) -> "TPMT_SYM_DEF":
        """Builds a TPMT_SYM_DEF from a tpm2-tools like specifier strings.

        TPMT_SYM_DEF can be built from the symmetric algorithm string specifiers that the tpm2-tools
        project uses, for example, strings like "aes128cbc".

        Args:
            alg (str): The string specifier for the algorithm type, bitsize, and mode. Note strings
            "aes" and "aes128" are shorthand for "aes128cfb".

        Returns:
            A populated TPMT_SYM_DEF for use.

        Raises:
            ValueError: If a string value is not of an expected format.

        Examples:
            .. code-block:: python

                TPMT_SYM_DEF.parse("aes256cfb")
                TPMT_SYM_DEF.parse("aes")
                TPMT_SYM_DEF.parse("aes128cbc")
        """
        t = cls()

        if alg is None or alg == "":
            alg = "aes128cfb" if is_restricted or is_rsapss else "null"

        if alg == "null":
            t.algorithm = TPM2_ALG.NULL
            return t

        if alg.startswith("aes"):
            t.algorithm = TPM2_ALG.AES
            alg = alg[3:]
        elif alg.startswith("camellia"):
            t.algorithm = TPM2_ALG.CAMELLIA
            alg = alg[8:]
        elif alg.startswith("sm4"):
            t.algorithm = TPM2_ALG.SM4
            alg = alg[3:]
        elif alg == "xor":
            t.algorithm = TPM2_ALG.XOR
            return t
        else:
            raise ValueError(
                f'Expected symmetric alg to be null, xor or start with one of aes, camellia, sm4, got: "{alg}"'
            )

        bits, mode = _handle_sym_common(alg, default_mode="cfb")
        t.keyBits.sym = bits
        t.mode.sym = mode
        return t


class TPMT_SYM_DEF_OBJECT(TPM_OBJECT):
    parse = classmethod(TPMT_SYM_DEF.parse.__func__)


class TPMT_PUBLIC(TPM_OBJECT):
    @staticmethod
    def _handle_rsa(objstr, templ):
        templ.type = TPM2_ALG.RSA

        if objstr is None or objstr == "":
            objstr = "2048"

        expected = ["1024", "2048", "3072", "4096"]
        if objstr not in expected:
            raise ValueError(
                f'Expected keybits for RSA to be one of {expected}, got:"{objstr}"'
            )

        keybits = int(objstr)
        templ.parameters.rsaDetail.keyBits = keybits

        return True

    @staticmethod
    def _handle_ecc(objstr, templ):
        templ.type = TPM2_ALG.ECC

        if objstr is None or objstr == "":
            curve = TPM2_ECC_CURVE.NIST_P256
        elif objstr.startswith("_"):
            curve = TPM2_ECC_CURVE.parse(objstr[1:])
        else:
            curve = TPM2_ECC_CURVE.parse(objstr)

        templ.parameters.eccDetail.curveID = curve
        templ.parameters.eccDetail.kdf.scheme = TPM2_ALG.NULL

        return True

    @staticmethod
    def _handle_aes(objstr, templ):
        templ.type = TPM2_ALG.SYMCIPHER
        templ.parameters.symDetail.sym.algorithm = TPM2_ALG.AES

        bits, mode = _handle_sym_common(objstr)
        templ.parameters.symDetail.sym.keyBits.sym = bits
        templ.parameters.symDetail.sym.mode.sym = mode
        return False

    @staticmethod
    def _handle_camellia(objstr, templ):
        templ.type = TPM2_ALG.SYMCIPHER
        templ.parameters.symDetail.sym.algorithm = TPM2_ALG.CAMELLIA

        bits, mode = _handle_sym_common(objstr)
        templ.parameters.symDetail.sym.keyBits.sym = bits
        templ.parameters.symDetail.sym.mode.sym = mode

        return False

    @staticmethod
    def _handle_sm4(objstr, templ):
        templ.type = TPM2_ALG.SYMCIPHER
        templ.parameters.symDetail.sym.algorithm = TPM2_ALG.SM4

        bits, mode = _handle_sym_common(objstr)
        if bits != 128:
            raise ValueError(f'Expected bits to be 128, got: "{bits}"')
        templ.parameters.symDetail.sym.keyBits.sym = bits
        templ.parameters.symDetail.sym.mode.sym = mode

        return False

    @staticmethod
    def _handle_xor(_, templ):
        templ.type = TPM2_ALG.KEYEDHASH
        templ.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG.XOR

        return True

    @staticmethod
    def _handle_hmac(_, templ):
        templ.type = TPM2_ALG.KEYEDHASH
        templ.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG.HMAC

        return True

    @staticmethod
    def _handle_keyedhash(_, templ):
        templ.type = TPM2_ALG.KEYEDHASH
        templ.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG.NULL

        return False

    @staticmethod
    def _error_on_conflicting_sign_attrs(templ):
        """
        If the scheme is set, both the encrypt and decrypt attributes cannot be set,
        check to see if this is the case, and turn down:
          - DECRYPT - If its a signing scheme.
          - ENCRYPT - If its an asymmetric enc scheme.

        :param templ: The template to modify
        """

        # Nothing to do
        if templ.parameters.asymDetail.scheme.scheme == TPM2_ALG.NULL:
            return

        is_both_set = bool(templ.objectAttributes & TPMA_OBJECT.SIGN_ENCRYPT) and bool(
            templ.objectAttributes & TPMA_OBJECT.DECRYPT
        )

        # One could smarten this up to behave like tpm2-tools and turn down the attribute, but for now
        # error on bad attribute sets
        if is_both_set:
            raise ParserAttributeError(
                "Cannot set both SIGN_ENCRYPT and DECRYPT in objectAttributes"
            )

    @staticmethod
    def _handle_scheme_rsa(scheme, templ):

        if scheme is None or len(scheme) == 0:
            scheme = "null"

        halg = ""
        # rsaes must match exactly takes no other params
        if scheme == "rsaes":
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.RSAES
            TPMT_PUBLIC._error_on_conflicting_sign_attrs(templ)
        elif scheme == "null":
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.NULL
        elif scheme.startswith("rsassa"):
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.RSASSA
            halg = scheme[len("rsassa") + 1 :]
        elif scheme.startswith("rsapss"):
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.RSAPSS
            halg = scheme[len("rsapss") + 1 :]
        elif scheme.startswith("oaep"):
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.OAEP
            halg = scheme[len("oaep") + 1 :]
        else:
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.NULL
            raise ValueError(
                f'Expected RSA scheme null or rsapss or prefix of rsapss, rsassa, got "{scheme}"'
            )

        if halg == "":
            halg = "sha256"

        templ.parameters.asymDetail.scheme.details.anySig.hashAlg = TPM2_ALG.parse(halg)

        TPMT_PUBLIC._error_on_conflicting_sign_attrs(templ)

        return True

    @staticmethod
    def _handle_scheme_ecc(scheme, templ):

        if scheme is None or len(scheme) == 0:
            scheme = "null"

        halg = ""
        if scheme.startswith("ecdsa"):
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.ECDSA
            halg = scheme[len("ecdsa") + 1 :]
        elif scheme.startswith("ecdh"):
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.ECDH
            halg = scheme[len("ecdh") + 1 :]
        elif scheme.startswith("ecschnorr"):
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.ECSCHNORR
            halg = scheme[len("ecschnorr") + 1 :]
        elif scheme.startswith("ecdaa"):
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.ECDAA
            counter = scheme[5:] if len(scheme) > 5 else "0"
            hunks = counter.split("-")
            counter = hunks[0]
            halg = hunks[1] if len(hunks) > 1 else ""
            templ.parameters.eccDetail.scheme.details.ecdaa.count = int(counter)
        elif scheme == "null":
            templ.parameters.eccDetail.scheme.scheme = TPM2_ALG.NULL
        else:
            templ.parameters.asymDetail.scheme.scheme = TPM2_ALG.NULL
            raise ValueError(
                f'Expected EC scheme null or prefix of oaep, ecdsa, ecdh, scshnorr, ecdaa, got "{scheme}"'
            )

        if halg == "":
            halg = "sha256"

        templ.parameters.asymDetail.scheme.details.anySig.hashAlg = TPM2_ALG.parse(halg)

        TPMT_PUBLIC._error_on_conflicting_sign_attrs(templ)

        return True

    @staticmethod
    def _handle_scheme_keyedhash(scheme, templ):

        if scheme is None or scheme == "":
            scheme = "sha256"

        halg = TPM2_ALG.parse(scheme)
        if templ.parameters.keyedHashDetail.scheme.scheme == TPM2_ALG.HMAC:
            templ.parameters.keyedHashDetail.scheme.details.hmac.hashAlg = halg
        elif templ.parameters.keyedHashDetail.scheme.scheme == TPM2_ALG.XOR:
            templ.parameters.keyedHashDetail.scheme.details.exclusiveOr.hashAlg = halg
            templ.parameters.keyedHashDetail.scheme.details.exclusiveOr.kdf = (
                TPM2_ALG.KDF1_SP800_108
            )
        else:
            raise ValueError(
                f'Expected one of HMAC or XOR, got: "{templ.parameters.keyedHashDetail.scheme.scheme}"'
            )

    @staticmethod
    def _handle_scheme(scheme, templ):
        if templ.type == TPM2_ALG.RSA:
            TPMT_PUBLIC._handle_scheme_rsa(scheme, templ)
        elif templ.type == TPM2_ALG.ECC:
            TPMT_PUBLIC._handle_scheme_ecc(scheme, templ)
        elif templ.type == TPM2_ALG.KEYEDHASH:
            TPMT_PUBLIC._handle_scheme_keyedhash(scheme, templ)
        else:
            # TODO make __str__ routine for int types
            raise ValueError(
                f'Expected object to be of type RSA, ECC or KEYEDHASH, got "{templ.type}"'
            )

    @staticmethod
    def _handle_asymdetail(detail, templ):

        if templ.type == TPM2_ALG.KEYEDHASH:
            if detail is not None:
                raise ValueError(
                    f'Keyedhash objects cannot have asym detail, got: "{detail}"'
                )
            return

        if templ.type != TPM2_ALG.RSA and templ.type != TPM2_ALG.ECC:
            raise ValueError(
                f'Expected only RSA and ECC objects to have asymdetail, got: "{templ.type}"'
            )

        is_restricted = bool(templ.objectAttributes & TPMA_OBJECT.RESTRICTED)
        is_rsapss = templ.parameters.asymDetail.scheme.scheme == TPM2_ALG.RSAPSS

        t = TPMT_SYM_DEF.parse(detail, is_restricted, is_rsapss)
        templ.parameters.symDetail.sym = t

    @classmethod
    def parse(
        cls,
        alg: str = "rsa",
        objectAttributes: Union[
            TPMA_OBJECT, int, str
        ] = TPMA_OBJECT.DEFAULT_TPM2_TOOLS_CREATE_ATTRS,
        nameAlg: Union[TPM2_ALG, int, str] = "sha256",
        authPolicy: bytes = None,
    ) -> "TPMT_PUBLIC":
        """Builds a TPMT_PUBLIC from a tpm2-tools like specifier strings.

        This builds the TPMT_PUBLIC structure which can be used in TPM2_Create and TPM2_CreatePrimary
        commands that map into the tpm2-tools project as tpm2 create and createprimary commandlets. Those
        commands take options: -G, -n, -L and -a option to specify the object to create. This method
        converts those options, but does not create the object like tpm2-tools.

        Args:
            alg (str): The string specifier for the objects algorithm type, bitsize, symmetric cipher
                and scheme. This is tpm2-tools option "-G" as described in:
                https://github.com/tpm2-software/tpm2-tools/blob/master/man/common/alg.md#complex-specifiers.

            objectAttiributes (TPMA_OBJECT, int, str): The objects attributes whihch can either the object attributes
                themselves or a nice name string value. This is tpm2-tools option "-a as described in:
                https://github.com/tpm2-software/tpm2-tools/blob/master/man/common/obj-attrs.md.

            nameAlg (TPM2_ALG, int, str): The hashing algorithm for the objects name, either the TPM2_ALG constant,
                integer value or a friendly name string. This is tpm2-tools option "-n" as described in:
                https://github.com/tpm2-software/tpm2-tools/blob/master/man/common/alg.md#hashing-algorithms

            authPolicy (bytes): The policy digest of the object. This is tpm2-tools option "-L".

        Returns:
            A populated TPMT_PUBLIC for use.

        Raises:
            ValueError: If a string value is not of an expected format.

        Examples:
            .. code-block:: python

                TPMT_PUBLIC.parse(
                    "ecc:ecdh-sha384",
                    objectAttributes=TPMA_OBJECT.DEFAULT_TPM2_TOOLS_CREATEPRIMARY_ATTRS)

                TPMT_PUBLIC.parse(
                    alg="xor:sha512",
                    nameAlg="sha256",
                    authPolicy=b'\xc5\x81sS\xf2\x9bc\x87r\xdf\x01\xd3\xbaowM\x96Q\xaf\x1a\xeeKEO\x82\xfeV\xf3\x13^[\x87')
        """
        templ = TPMT_PUBLIC()

        if isinstance(nameAlg, str):
            nameAlg = TPM2_ALG.parse(nameAlg)
        templ.nameAlg = nameAlg

        if isinstance(objectAttributes, str):
            objectAttributes = TPMA_OBJECT.parse(objectAttributes)
        templ.objectAttributes = objectAttributes

        if authPolicy is not None:
            templ.authPolicy = authPolicy

        alg = alg.lower()

        hunks = alg.split(":")
        objstr = hunks[0].lower()
        scheme = hunks[1].lower() if len(hunks) > 1 else None
        symdetail = hunks[2].lower() if len(hunks) > 2 else None

        expected = ("rsa", "ecc", "aes", "camellia", "sm4", "xor", "hmac", "keyedhash")

        keep_processing = False
        prefix = tuple(filter(lambda x: objstr.startswith(x), expected))
        if len(prefix) == 1:
            prefix = prefix[0]
            keep_processing = getattr(TPMT_PUBLIC, f"_handle_{prefix}")(
                objstr[len(prefix) :], templ
            )
        else:
            raise ValueError(
                f'Expected object prefix to be one of {expected}, got: "{objstr}"'
            )

        if not keep_processing:
            if scheme:
                raise ValueError(
                    f'{prefix} objects cannot have additional specifiers, got: "{scheme}"'
                )
            return templ

        # at this point we either have scheme as a scheme or an asym detail
        try:
            TPMT_PUBLIC._handle_scheme(scheme, templ)
        except ValueError:
            # nope try it as asymdetail
            symdetail = scheme

        TPMT_PUBLIC._handle_asymdetail(symdetail, templ)

        return templ

    @classmethod
    def from_pem(
        cls,
        data: bytes,
        nameAlg: Union[TPM2_ALG, int] = TPM2_ALG.SHA256,
        objectAttributes: Union[TPMA_OBJECT, int] = (
            TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH
        ),
        symmetric: TPMT_SYM_DEF_OBJECT = None,
        scheme: TPMT_ASYM_SCHEME = None,
        password: bytes = None,
    ) -> "TPMT_PUBLIC":
        """Decode the public part from standard key encodings.

        Currently supports PEM, DER and SSH encoded public keys.

        Args:
            data (bytes): The encoded public key.
            nameAlg (TPM2_ALG, int): The name algorithm for the public area, default is TPM2_ALG.SHA256.
            objectAttributes (TPMA_OBJECT, int): The object attributes for the public area, default is (TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH).
            symmetric (TPMT_SYM_DEF_OBJECT) optional: The symmetric definition to use for the public area, default is None.
            scheme (TPMT_ASYM_SCHEME) optional: The signing/key exchange scheme to use for the public area, default is None.
            password (bytes) optional: The password used to decrypt the key, default is None.

        Returns:
            Returns a TPMT_PUBLIC instance.

        Raises:
            ValueError: If key parameters are not supported.

        Example:
            .. code-block:: python

                ecc_key_pem = open('path/to/myecckey.pem').read().encode()
                TPMT_PUBLIC.from_pem(ecc_key_pem)
        """
        p = cls()
        _public_from_encoding(data, p, password=password)
        p.nameAlg = nameAlg
        if isinstance(objectAttributes, str):
            objectAttributes = TPMA_OBJECT.parse(objectAttributes)
        p.objectAttributes = objectAttributes
        if symmetric is None:
            p.parameters.asymDetail.symmetric.algorithm = TPM2_ALG.NULL
        elif isinstance(symmetric, str):
            TPMT_PUBLIC._handle_asymdetail(symmetric, p)
        else:
            p.parameters.asymDetail.symmetric = symmetric
        if scheme is None:
            p.parameters.asymDetail.scheme.scheme = TPM2_ALG.NULL
        elif isinstance(scheme, str):
            TPMT_PUBLIC._handle_scheme(scheme, p)
        else:
            p.parameters.asymDetail.scheme = scheme
        if p.type == TPM2_ALG.ECC:
            p.parameters.eccDetail.kdf.scheme = TPM2_ALG.NULL
        return p

    def to_pem(self) -> bytes:
        """Encode the public key as PEM encoded ASN.1.

        Returns:
            Returns the PEM encoded key as bytes.

        Raises:
            ValueError: If key type is not supported.

        Example:
            .. code-block:: python

                with ESAPI() as e:
                    # public parameter is index 1 in the return tuple
                    pub = e.create_primary(None)[1]
                    pub.publicArea.to_pem()
        """

        return _public_to_pem(self, "pem")

    def to_der(self) -> bytes:
        """Encode the public key as DER encoded ASN.1.

        Returns:
            Returns the DER encoded key as bytes.

        Raises:
            ValueError: If key type is not supported.

        Example:
            .. code-block:: python

                with ESAPI() as e:
                    # public parameter is index 1 in the return tuple
                    pub = e.create_primary(None)[1]
                    pub.publicArea.to_der()
        """

        return _public_to_pem(self, "der")

    def to_ssh(self) -> bytes:
        """Encode the public key in OpenSSH format

        Returns:
            Returns the OpenSSH encoded key as bytes.

        Raises:
            ValueError: If key type is not supported.

        Example:
            .. code-block:: python

                with ESAPI() as e:
                    # public parameter is index 1 in the return tuple
                    pub = e.create_primary(None)[1]
                    pub.publicArea.to_ssh()
        """

        return _public_to_pem(self, "ssh")

    def get_name(self) -> TPM2B_NAME:
        """Get the TPM name of the public area.

        This function requires a populated TPMT_PUBLIC and will NOT go to the TPM
        to retrieve the name, and instead calculates it manually.

        Returns:
            Returns TPM2B_NAME.

        Raises:
            ValueError: Unsupported name digest algorithm.
        """
        name = _getname(self)
        return TPM2B_NAME(name)


class TPM2B_ATTEST(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_CONTEXT_DATA(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_CONTEXT_SENSITIVE(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_CREATION_DATA(TPM_OBJECT):
    pass


class TPM2B_DATA(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_DIGEST(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_ECC_PARAMETER(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_ECC_POINT(TPM_OBJECT):
    pass


class TPM2B_ENCRYPTED_SECRET(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_EVENT(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_ID_OBJECT(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_IV(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_MAX_BUFFER(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_MAX_NV_BUFFER(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_NV_PUBLIC(TPM_OBJECT):
    def get_name(self) -> TPM2B_NAME:
        """Get the TPM name of the NV public area.

        This function requires a populated TPM2B_NV_PUBLIC and will NOT go to the TPM
        to retrieve the name, and instead calculates it manually.

        Returns:
            Returns TPM2B_NAME.

        Raises:
            ValueError: Unsupported name digest algorithm.
        """
        return self.nvPublic.get_name()


class TPM2B_PRIVATE(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_PRIVATE_KEY_RSA(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_PRIVATE_VENDOR_SPECIFIC(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_PUBLIC(TPM_OBJECT):
    @classmethod
    def from_pem(
        cls,
        data: bytes,
        nameAlg: Union[TPM2_ALG, int] = TPM2_ALG.SHA256,
        objectAttributes: Union[TPMA_OBJECT, int] = (
            TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH
        ),
        symmetric: TPMT_SYM_DEF_OBJECT = None,
        scheme: TPMT_ASYM_SCHEME = None,
        password: bytes = None,
    ) -> "TPM2B_PUBLIC":
        """Decode the public part from standard key encodings.

        Currently supports PEM, DER and SSH encoded public keys.

        Args:
            data (bytes): The encoded public key.
            nameAlg (TPM2_ALG, int): The name algorithm for the public area, default is TPM2_ALG.SHA256.
            objectAttributes (TPMA_OBJECT, int): The object attributes for the public area, default is (TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH).
            symmetric (TPMT_SYM_DEF_OBJECT) optional: The symmetric definition to use for the public area, default is None.
            scheme (TPMT_ASYM_SCHEME) optional: The signing/key exchange scheme to use for the public area, default is None.
            password (bytes) optional: The password used to decrypt the key, default is None.

        Returns:
            Returns a TPMT_PUBLIC instance.

        Raises:
            ValueError: If key parameters are not supported.

        Example:
            .. code-block:: python

                ecc_key_pem = open('path/to/myecckey.pem').read().encode()
                TP2B_PUBLIC.from_pem(ecc_key_pem)
        """

        return cls(
            publicArea=TPMT_PUBLIC.from_pem(
                data, nameAlg, objectAttributes, symmetric, scheme, password
            )
        )

    def to_pem(self) -> bytes:
        """Encode the public key as PEM encoded ASN.1.

        Returns:
            Returns the PEM encoded key as bytes.

        Raises:
            ValueError: If key type is not supported.

        Example:
            .. code-block:: python

                with ESAPI() as e:
                    # public parameter is index 1 in the return tuple
                    pub = e.create_primary(None)[1]
                    pub.to_pem()
        """

        return self.publicArea.to_pem()

    def to_der(self) -> bytes:
        """Encode the public key as DER encoded ASN.1.

        Returns:
            Returns the DER encoded key as bytes.

        Raises:
            ValueError: If key type is not supported.

        Example:
            .. code-block:: python

                with ESAPI() as e:
                    # public parameter is index 1 in the return tuple
                    pub = e.create_primary(None)[1]
                    pub.to_der()
        """

        return self.publicArea.to_der()

    def to_ssh(self) -> bytes:
        """Encode the public key in OpenSSH format

        Returns:
            Returns the OpenSSH encoded key as bytes.

        Raises:
            ValueError: If key type is not supported.

        Example:
            .. code-block:: python

                with ESAPI() as e:
                    # public parameter is index 1 in the return tuple
                    pub = e.create_primary(None)[1]
                    pub.to_ssh()
        """

        return self.publicArea.to_ssh()

    def get_name(self) -> TPM2B_NAME:
        """Get the TPM name of the public area.

        This function requires a populated TPM2B_PUBLIC and will NOT go to the TPM
        to retrieve the name, and instead calculates it manually.

        Returns:
            Returns TPM2B_NAME.

        Raises:
            ValueError: Unsupported name digest algorithm.
        """
        return self.publicArea.get_name()

    @classmethod
    def parse(
        cls,
        alg="rsa",
        objectAttributes=TPMA_OBJECT.DEFAULT_TPM2_TOOLS_CREATE_ATTRS,
        nameAlg="sha256",
        authPolicy=None,
    ) -> "TPM2B_PUBLIC":
        """Builds a TPM2B_PUBLIC from a tpm2-tools like specifier strings.

        This builds the TPM2B_PUBLIC structure which can be used in TPM2_Create and TPM2_CreatePrimary
        commands that map into the tpm2-tools project as tpm2 create and createprimary commandlets. Those
        commands take options: -G, -n, -L and -a option to specify the object to create. This method
        converts those options, but does not create the object like tpm2-tools.

        Args:
            alg (str): The string specifier for the objects algorithm type, bitsize, symmetric cipher
                and scheme. This is tpm2-tools option "-G" as described in:
                https://github.com/tpm2-software/tpm2-tools/blob/master/man/common/alg.md#complex-specifiers.

            objectAttiributes (TPMA_OBJECT, int, str): The objects attributes whihch can either the object attributes
                themselves or a nice name string value. This is tpm2-tools option "-a as described in:
                https://github.com/tpm2-software/tpm2-tools/blob/master/man/common/obj-attrs.md.

            nameAlg (TPM2_ALG, int, str): The hashing algorithm for the objects name, either the TPM2_ALG constant,
                integer value or a friendly name string. This is tpm2-tools option "-n" as described in:
                https://github.com/tpm2-software/tpm2-tools/blob/master/man/common/alg.md#hashing-algorithms

            authPolicy (bytes): The policy digest of the object. This is tpm2-tools option "-L".

        Returns:
            A populated TPMT_PUBLIC for use.

        Raises:
            ValueError: If a string value is not of an expected format.

        Examples:
            .. code-block:: python

                TPM2B_PUBLIC.parse(
                    "ecc:ecdh-sha384",
                    objectAttributes=TPMA_OBJECT.DEFAULT_TPM2_TOOLS_CREATEPRIMARY_ATTRS)

                TPM2B_PUBLIC.parse(
                    alg="xor:sha512",
                    nameAlg="sha256",
                    authPolicy=b'\xc5\x81sS\xf2\x9bc\x87r\xdf\x01\xd3\xbaowM\x96Q\xaf\x1a\xeeKEO\x82\xfeV\xf3\x13^[\x87')
        """

        return cls(TPMT_PUBLIC.parse(alg, objectAttributes, nameAlg, authPolicy))


class TPM2B_PUBLIC_KEY_RSA(TPM2B_SIMPLE_OBJECT):
    pass


class TPMT_KEYEDHASH_SCHEME(TPM_OBJECT):
    pass


class TPM2B_SENSITIVE(TPM_OBJECT):
    @classmethod
    def from_pem(
        cls, data: bytes, password: Optional[bytes] = None
    ) -> "TPM2B_SENSITIVE":
        """Decode the private part from standard key encodings.

        Currently supports PEM, DER and SSH encoded private keys.

        Args:
            data (bytes): The encoded key as bytes.
            password (bytes): The password used to decrypt the key, default is None.

        Returns:
            Returns an instance of TPM2B_SENSITIVE.

        Raises:
            ValueError: If key parameters are not supported.

        Example:
            .. code-block:: python

                rsa_private_key = open('path/to/my/rsaprivatekey.pem').read().encode()
                TPM2B_SENSITIVE.from_pem(rsa_private_key)
        """
        p = TPMT_SENSITIVE.from_pem(data, password)
        return cls(sensitiveArea=p)

    @classmethod
    def keyedhash_from_secret(
        cls,
        secret: bytes,
        nameAlg: Union[TPM2_ALG, int] = TPM2_ALG.SHA256,
        objectAttributes: Union[TPMA_OBJECT, int] = (
            TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH
        ),
        scheme: TPMT_KEYEDHASH_SCHEME = None,
        seed: bytes = None,
    ) -> Tuple["TPM2B_SENSITIVE", TPM2B_PUBLIC]:
        """Generate the private and public part for a keyed hash object from a secret.

        Args:
            secret (bytes): The HMAC key / data to be sealed.
            nameAlg (TPM2_ALG, int): The name algorithm for the public part, default is TPM2_ALG.SHA256.
            objectAttributes (TPMA_OBJECT, int): The object attributes for the public area, default is (TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH).
            scheme (TPMT_KEYEDHASH_SCHEME) optional: The signing/key exchange scheme to use for the public area, default is None.
            seed (bytes) optional: The obfuscate value, default is a randomized value.

        Returns:
            A tuple of TPM2B_SENSITIVE and TPM2B_PUBLIC

        Raises:
            ValueError: If key parameters are not supported.

        Example:
            .. code-block:: python

                secret = b"secret key"
                scheme = TPMT_KEYEDHASH_SCHEME(scheme=TPM2_ALG.HMAC)
                scheme.details.hmac.hashAlg = TPM2_ALG.SHA256
                (sens, pub) = TPM2B_SENSITIVE.keyedhash_from_secret(secret, scheme=scheme)
        """
        sa, pa = TPMT_SENSITIVE.keyedhash_from_secret(
            secret, nameAlg, objectAttributes, scheme, seed
        )
        priv = TPM2B_SENSITIVE(sensitiveArea=sa)
        pub = TPM2B_PUBLIC(publicArea=pa)
        return (priv, pub)

    @classmethod
    def symcipher_from_secret(
        cls,
        secret: bytes,
        algorithm: Union[TPM2_ALG, int] = TPM2_ALG.AES,
        mode: Union[TPM2_ALG, int] = TPM2_ALG.CFB,
        nameAlg: Union[TPM2_ALG, int] = TPM2_ALG.SHA256,
        objectAttributes: Union[TPMA_OBJECT, int] = (
            TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH
        ),
        seed: bytes = None,
    ) -> Tuple["TPM2B_SENSITIVE", TPM2B_PUBLIC]:
        """Generate the private and public part for a symcipher object from a secret.

        Args:
            secret (bytes): the symmetric key.
            algorithm (TPM2_ALG, int): The symmetric cipher algorithm to use, default is TPM2_ALG.AES.
            mode (TPM2_ALG, int): The symmetric mode to use, default is TPM2_ALG.CFB.
            nameAlg (TPM2_ALG, int): The name algorithm for the public part, default is TPM2_ALG.SHA256.
            objectAttributes (TPMA_OBJECT, int): The object attributes for the public area, default is (TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH).
            seed (bytes) optional: The obfuscate value, default is a randomized value.

        Returns:
            A tuple of TPM2B_SENSITIVE and TPM2B_PUBLIC

        Example:
            .. code-block:: python

                secret = b"\xf1" * 32
                sens, pub = TPM2B_SENSITIVE.symcipher_from_secret(secret)
        """
        sa, pa = TPMT_SENSITIVE.symcipher_from_secret(
            secret, algorithm, mode, nameAlg, objectAttributes, seed
        )
        priv = TPM2B_SENSITIVE(sensitiveArea=sa)
        pub = TPM2B_PUBLIC(publicArea=pa)
        return (priv, pub)

    def to_pem(self, public: TPMT_PUBLIC, password=None) -> bytes:
        """Encode the key as PEM encoded ASN.1.

        Args:
            public(TPMT_PUBLIC): The corresponding public key.
            password(bytes): An optional password for encrypting the PEM with.

        Returns:
            Returns the PEM encoding as bytes.

        Raises:
            ValueError: Unsupported key type.

        Example:
            .. code-block:: python

                rsa_private_key = open('path/to/my/rsaprivatekey.pem').read().encode()
                priv = TPM2B_SENSITIVE.from_pem(rsa_private_key)
                pub = TPM2B_PUBLIC.from_pem(rsa_private_key)
                priv.to_pem(pub.publicArea)
        """
        return self.sensitiveArea.to_pem(public, password)

    def to_der(self, public: TPMT_PUBLIC) -> bytes:
        """Encode the key as DER encoded ASN.1.

        public(TPMT_PUBLIC): The corresponding public key.

        Returns:
            Returns the DER encoding as bytes.

        Raises:
            ValueError: Unsupported key type.

        Example:
            .. code-block:: python

                rsa_private_key = open('path/to/my/rsaprivatekey.pem').read().encode()
                priv = TPM2B_SENSITIVE.from_pem(rsa_private_key)
                pub = TPM2B_PUBLIC.from_pem(rsa_private_key)
                priv.to_der(pub.publicArea)
        """

        return self.sensitiveArea.to_der(public)

    def to_ssh(self, public: TPMT_PUBLIC, password: bytes = None) -> bytes:
        """Encode the key as OPENSSH PEM format.

        Args:
            public(TPMT_PUBLIC): The corresponding public key.
            password(bytes): An optional password for encrypting the PEM with.

        Returns:
            Returns the PEM OPENSSH encoding as bytes.

        Raises:
            ValueError: Unsupported key type.

        Example:
            .. code-block:: python

                rsa_private_key = open('path/to/my/rsaprivatekey.pem').read().encode()
                priv = TPM2B_SENSITIVE.from_pem(rsa_private_key)
                pub = TPM2B_PUBLIC.from_pem(rsa_private_key)
                priv.to_ssh(pub.publicArea)
        """

        return self.sensitiveArea.to_ssh(public, password=password)


class TPM2B_SENSITIVE_CREATE(TPM_OBJECT):
    pass


class TPM2B_SENSITIVE_DATA(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_SYM_KEY(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_TEMPLATE(TPM2B_SIMPLE_OBJECT):
    pass


class TPML_AC_CAPABILITIES(TPML_OBJECT):
    pass


class TPML_ALG(TPML_OBJECT):
    @classmethod
    def parse(cls, algorithms: str) -> "TPML_ALG":
        """Convert an comma separated list of algorithm friendly string names to a list of numeric constants.

        Friendly algorithm names are the constants representing algorithms found in the TPM2_ALG class.
        The string identifiers are those understood by TPM2_ALG.parse.

        Args:
            algorithms(str): A comma separated list of algorithm friendly names. May be a list of one item with no
                comma.

        Returns:
            A populated TPML_ALG

        Raises:
            ValueError: Invalid algorithms list.

        Example:
            .. code-block:: python

                TPML_ALG("aes")
                TPML_ALG("aes,sha256")
        """

        if algorithms is None or len(algorithms) == 0:
            raise ValueError(
                f"Expected algorithms to be not None or len > 0, got: {algorithms}"
            )

        alglist = []
        for a in algorithms.split(","):
            a = a.strip()
            if len(a) > 0:
                alglist.append(TPM2_ALG.parse(a))

        if len(alglist) == 0:
            raise ValueError(f'No algorithms found in algorithms, got "{algorithms}"')

        return TPML_ALG(alglist)


class TPML_ALG_PROPERTY(TPML_OBJECT):
    pass


class TPML_CC(TPML_OBJECT):
    pass


class TPML_CCA(TPML_OBJECT):
    pass


class TPML_DIGEST(TPML_OBJECT):
    pass


class TPML_DIGEST_VALUES(TPML_OBJECT):
    pass


class TPML_ECC_CURVE(TPML_OBJECT):
    pass


class TPML_HANDLE(TPML_OBJECT):
    pass


class TPML_INTEL_PTT_PROPERTY(TPML_OBJECT):
    pass


class TPML_PCR_SELECTION(TPML_OBJECT):
    @staticmethod
    def parse(selections: str) -> "TPML_PCR_SELECTION":
        """Convert a PCR selection string into the TPML_PCR_SELECTION data structure.

        PCR Bank Selection lists follow the below specification: ::

        <BANK>:<PCR>[,<PCR>] or <BANK>:all

        multiple banks may be separated by '+'.

        For Example "sha1:3,4+sha256:all", will select PCRs 3 and 4 from the SHA1 bank
        and PCRs 0 to 23 from the SHA256 bank.

        Args:
            algorithms(str): A comma separated list of algorithm friendly names. May be a list of one item with no
                comma.

        Returns:
            A populated TPML_PCR_SELECTION

        Raises:
            ValueError: Invalid algorithms list.

        Example:
            .. code-block:: python

                TPML_PCR_SELECTION.parse("sha256:1,3,5,7")
                TPML_PCR_SELECTION.parse("sha1:3,4+sha256:all")
        """

        if selections is None or len(selections) == 0:
            return TPML_PCR_SELECTION()

        selectors = selections.split("+") if "+" in selections else [selections]

        if len(selectors) - 1 != selections.count("+"):
            raise ValueError(
                f"Malformed PCR bank selection list (unbalanced +), got: {selections}"
            )

        for x in selectors:
            if len(x) == 0:
                raise ValueError(
                    f"Malformed PCR bank selection list (unbalanced +), got: {selections}"
                )

        count = len(selectors)
        if count > _TPM2_NUM_PCR_BANKS:
            raise ValueError(
                f"PCR Selection list greater than {_TPM2_NUM_PCR_BANKS}, "
                f"got {len(selectors)}"
            )

        selections = [TPMS_PCR_SELECTION.parse(x) for x in selectors]

        return TPML_PCR_SELECTION(selections)


class TPML_TAGGED_PCR_PROPERTY(TPML_OBJECT):
    pass


class TPML_TAGGED_TPM_PROPERTY(TPML_OBJECT):
    pass


class TPMS_AC_OUTPUT(TPM_OBJECT):
    pass


class TPMS_ALGORITHM_DESCRIPTION(TPM_OBJECT):
    pass


class TPMS_ALGORITHM_DETAIL_ECC(TPM_OBJECT):
    pass


class TPMS_ALG_PROPERTY(TPM_OBJECT):
    pass


class TPMS_ASYM_PARMS(TPM_OBJECT):
    pass


class TPMU_ATTEST(TPMU_OBJECT):
    pass


class TPMS_ATTEST(TPM_OBJECT):
    pass


class TPMS_AUTH_COMMAND(TPM_OBJECT):
    pass


class TPMS_AUTH_RESPONSE(TPM_OBJECT):
    pass


class TPMU_CAPABILITIES(TPMU_OBJECT):
    pass


class TPMS_CAPABILITY_DATA(TPM_OBJECT):
    pass


class TPMS_CERTIFY_INFO(TPM_OBJECT):
    pass


class TPMS_CLOCK_INFO(TPM_OBJECT):
    pass


class TPMS_COMMAND_AUDIT_INFO(TPM_OBJECT):
    pass


class TPMS_CONTEXT(TPM_OBJECT):
    @classmethod
    def from_tools(cls, data: bytes) -> "TPMS_CONTEXT":
        """Unmarshal a tpm2-tools context blob.

        Args:
            data (bytes): The bytes from a tpm2-tools context file.

        Returns:
            Returns a TPMS_CONTEXT instance.

        Raises:
            ValueError: if the header contains bad values
        """
        magic = int.from_bytes(data[0:4], byteorder="big")
        if magic != _TPM2_TOOLS_MAGIC:
            raise ValueError(
                f"bad magic, expected 0x{_TPM2_TOOLS_MAGIC:X}, got 0x{magic:X}"
            )
        version = int.from_bytes(data[4:8], byteorder="big")
        if version not in (
            _TPM2_TOOLS_VERSION,
            _TPM2_TOOLS_SESSION_VERSION,
        ):
            raise ValueError(
                f"bad version, expected {_TPM2_TOOLS_VERSION} or "
                f"{_TPM2_TOOLS_SESSION_VERSION}, got {version}"
            )
        ctx = cls()
        if version == _TPM2_TOOLS_SESSION_VERSION:
            # tpm2-tools version 2 context format is:
            # magic + version 2 + TPM2_SE + TPM2_ALG + version 1 context
            # as we can't store the session type or digest alg, just skip them
            return cls.from_tools(data[11:])
        ctx.hierarchy = int.from_bytes(data[8:12], byteorder="big")
        ctx.savedHandle = int.from_bytes(data[12:16], byteorder="big")
        ctx.sequence = int.from_bytes(data[16:24], byteorder="big")
        ctx.contextBlob, _ = TPM2B_CONTEXT_DATA.unmarshal(data[24:])
        return ctx

    def to_tools(self, session_type: TPM2_SE = None, auth_hash: TPM2_ALG = None):
        """Marshal the context into a tpm2-tools context blob.

        Args:
            session_type (TPM2_SE): The session type, default is None.
            auth_hash (TPM2_ALG): The session hash algorithm, default is None.

        Note:
            Both session_type and auth_hash are required for HMAC and policy sessions.

        Returns:
            The context blob as bytes

        Raises:
            TypeError: if session_type and auth_hash is missing for a session context.
        """

        handle_range = TPM2_HR.RANGE_MASK & self.savedHandle
        if handle_range in (TPM2_HR.HMAC_SESSION, TPM2_HR.POLICY_SESSION) and (
            session_type is None or auth_hash is None
        ):
            raise TypeError(
                "session_type and auth_hash most be defined for session contexts"
            )

        chunks = []
        if session_type is not None:
            chunks.extend(
                (
                    _TPM2_TOOLS_MAGIC.to_bytes(4, "big"),
                    _TPM2_TOOLS_SESSION_VERSION.to_bytes(4, "big"),
                    session_type.to_bytes(1, "big"),
                    auth_hash.to_bytes(2, "big"),
                )
            )
        chunks.extend(
            (
                _TPM2_TOOLS_MAGIC.to_bytes(4, "big"),
                _TPM2_TOOLS_VERSION.to_bytes(4, "big"),
                self.hierarchy.to_bytes(4, "big"),
                self.savedHandle.to_bytes(4, "big"),
                self.sequence.to_bytes(8, "big"),
                self.contextBlob.marshal(),
            )
        )
        return b"".join(chunks)


class TPMS_CONTEXT_DATA(TPM_OBJECT):
    pass


class TPMS_CREATION_DATA(TPM_OBJECT):
    pass


class TPMS_CREATION_INFO(TPM_OBJECT):
    pass


class TPMS_ECC_PARMS(TPM_OBJECT):
    pass


class TPMS_ECC_POINT(TPM_OBJECT):
    pass


class TPMS_EMPTY(TPM_OBJECT):
    pass


class TPMS_ID_OBJECT(TPM_OBJECT):
    pass


class TPMS_KEYEDHASH_PARMS(TPM_OBJECT):
    pass


class TPMS_NV_CERTIFY_INFO(TPM_OBJECT):
    pass


class TPMS_NV_PIN_COUNTER_PARAMETERS(TPM_OBJECT):
    pass


class TPMS_NV_PUBLIC(TPM_OBJECT):
    def get_name(self) -> TPM2B_NAME:
        """Get the TPM name of the NV public area.

        Returns:
            Returns TPM2B_NAME.
        """
        name = _getname(self)
        return TPM2B_NAME(name)


class TPMS_PCR_SELECT(TPM_OBJECT):
    pass


class TPMS_PCR_SELECTION(TPM_OBJECT):
    def __init__(self, pcrs=None, **kwargs):
        super().__init__(**kwargs)

        if not pcrs:
            return

        if bool(self.hash) != bool(pcrs):
            raise ValueError("hash and pcrs MUST be specified")

        self.sizeofSelect = 3

        if pcrs == "all" or (len(pcrs) == 1 and pcrs[0] == "all"):
            self.pcrSelect[0] = 0xFF
            self.pcrSelect[1] = 0xFF
            self.pcrSelect[2] = 0xFF
            return

        for pcr in pcrs:
            if pcr < 0 or pcr > _TPM2_PCR_LAST:
                raise ValueError(f"PCR Index out of range, got {pcr}")
            self.pcrSelect[pcr // 8] |= 1 << (pcr % 8)

    @staticmethod
    def parse(selection: str) -> "TPMS_PCR_SELECTION":
        """Given a PCR selection string populate a TPMS_PCR_SELECTION structure.

        A PCR Bank selection lists: ::

        <BANK>:<PCR>[,<PCR>] or <BANK>:all

        For Example "sha1:3,4", will select PCRs 3 and 4 from the SHA1 bank.

        Args:
            selection(str): A PCR selection string.

        Returns:
            A populated TPMS_PCR_SELECTION

        Raises:
            ValueError: Invalid PCR specification.

        Example:
            .. code-block:: python

                TPMS_PCR_SELECTION.parse("sha256:1,3,5,7")
                TPMS_PCR_SELECTION.parse("sha1:all")
        """

        if selection is None or len(selection) == 0:
            raise ValueError(
                f'Expected selection to be not None and len > 0, got: "{selection}"'
            )

        hunks = [x.strip() for x in selection.split(":")]
        if len(hunks) != 2:
            raise ValueError(f"PCR Selection malformed, got {selection}")

        try:
            halg = int(hunks[0], 0)
        except ValueError:
            halg = TPM2_ALG.parse(hunks[0])

        if hunks[1] != "all":
            try:
                pcrs = [int(x.strip(), 0) for x in hunks[1].split(",")]
            except ValueError:
                raise ValueError(f"Expected PCR number, got {hunks[1]}")
        else:
            pcrs = hunks[1]

        return TPMS_PCR_SELECTION(hash=halg, pcrs=pcrs)


class TPMS_QUOTE_INFO(TPM_OBJECT):
    pass


class TPMS_RSA_PARMS(TPM_OBJECT):
    pass


class TPMS_SCHEME_ECDAA(TPM_OBJECT):
    pass


class TPMS_SCHEME_HASH(TPM_OBJECT):
    pass


class TPMS_SCHEME_XOR(TPM_OBJECT):
    pass


class TPMS_SENSITIVE_CREATE(TPM_OBJECT):
    pass


class TPMS_SESSION_AUDIT_INFO(TPM_OBJECT):
    pass


class TPMS_SIGNATURE_ECC(TPM_OBJECT):
    pass


class TPMS_SIGNATURE_RSA(TPM_OBJECT):
    pass


class TPMS_SYMCIPHER_PARMS(TPM_OBJECT):
    pass


class TPMS_TAGGED_PCR_SELECT(TPM_OBJECT):
    pass


class TPMS_TAGGED_PROPERTY(TPM_OBJECT):
    pass


class TPMS_TIME_ATTEST_INFO(TPM_OBJECT):
    pass


class TPMS_TIME_INFO(TPM_OBJECT):
    pass


class TPMT_ECC_SCHEME(TPM_OBJECT):
    pass


class TPMU_ASYM_SCHEME(TPMU_OBJECT):
    pass


class TPMU_KDF_SCHEME(TPMU_OBJECT):
    pass


class TPMT_KDF_SCHEME(TPM_OBJECT):
    pass


class TPMT_TK_CREATION(TPM_OBJECT):
    pass


class TPMT_RSA_SCHEME(TPM_OBJECT):
    pass


class TPMU_SYM_KEY_BITS(TPMU_OBJECT):
    pass


class TPMU_SYM_MODE(TPMU_OBJECT):
    pass


class TPM2B_AUTH(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_NONCE(TPM2B_SIMPLE_OBJECT):
    pass


class TPMU_PUBLIC_ID(TPMU_OBJECT):
    pass


class TPMT_SENSITIVE(TPM_OBJECT):
    @classmethod
    def from_pem(cls, data, password: Optional[bytes] = None):
        """Decode the private part from standard key encodings.

        Currently supports PEM, DER and SSH encoded private keys.

        Args:
            data (bytes): The encoded key as bytes.
            password (bytes): The password used to decrypt the key, default is None.

        Returns:
            Returns an instance of TPMT_SENSITIVE.
        """
        p = cls()
        _private_from_encoding(data, p, password)
        return p

    @classmethod
    def keyedhash_from_secret(
        cls,
        secret,
        nameAlg=TPM2_ALG.SHA256,
        objectAttributes=(
            TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH
        ),
        scheme: Optional[TPMT_KEYEDHASH_SCHEME] = None,
        seed: Optional[bytes] = None,
    ):
        """Generate the private and public part for a keyed hash object from a secret.

        Args:
            secret (bytes): The HMAC key / data to be sealed.
            nameAlg (int): The name algorithm for the public part, default is TPM2_ALG.SHA256.
            objectAttributes (int): The object attributes for the public area, default is (TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH).
            scheme (TPMT_KEYEDHASH_SCHEME): The signing/key exchange scheme to use for the public area, default is None.
            seed (bytes): The obfuscate value, default is a randomized value.

        Returns:
            A tuple of of TPMT_SENSITIVE and TPMT_PUBLIC
        """
        pub = TPMT_PUBLIC(
            type=TPM2_ALG.KEYEDHASH, nameAlg=nameAlg, objectAttributes=objectAttributes
        )
        if scheme is None:
            pub.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG.NULL
        else:
            pub.parameters.keyedHashDetail.scheme = scheme
        digsize = _get_digest_size(nameAlg)
        if seed and len(seed) != digsize:
            raise ValueError(
                f"invalid seed size, expected {digsize} but got {len(seed)}"
            )
        if not seed:
            seed = secrets.token_bytes(digsize)
        pub.unique.keyedHash = _calculate_sym_unique(nameAlg, secret, seed)
        priv = cls(sensitiveType=TPM2_ALG.KEYEDHASH)
        priv.sensitive.bits = secret
        priv.seedValue = seed
        return (priv, pub)

    @classmethod
    def symcipher_from_secret(
        cls,
        secret,
        algorithm=TPM2_ALG.AES,
        mode=TPM2_ALG.CFB,
        nameAlg=TPM2_ALG.SHA256,
        objectAttributes=(
            TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH
        ),
        seed: Optional[bytes] = None,
    ):
        """
        Generate the private and public part for a symcipher object from a secret.

        Args:
            secret (bytes): the symmetric key.
            algorithm (int): The symmetric cipher algorithm to use, default is TPM2_ALG.AES.
            mode (int): The symmetric mode to use, default is TPM2_ALG.CFB.
            nameAlg (int): The name algorithm for the public part, default is TPM2_ALG.SHA256.
            objectAttributes (int): The object attributes for the public area, default is (TPMA_OBJECT.DECRYPT | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH).
            seed (bytes): The obfuscate value, default is a randomized value.

        Returns:
            A tuple of TPMT_SENSITIVE and TPMT_PUBLIC
        """
        nbits = len(secret) * 8
        if algorithm == TPM2_ALG.SM4 and nbits != 128:
            raise ValueError(f"invalid key size, expected 128, got {nbits}")
        if nbits not in (128, 192, 256):
            raise ValueError(
                f"invalid key size, expected 128, 192 or 256 bits, got {nbits}"
            )
        pub = TPMT_PUBLIC(
            type=TPM2_ALG.SYMCIPHER, nameAlg=nameAlg, objectAttributes=objectAttributes
        )
        pub.parameters.symDetail.sym.keyBits.sym = nbits
        pub.parameters.symDetail.sym.algorithm = algorithm
        pub.parameters.symDetail.sym.mode.sym = mode
        digsize = _get_digest_size(nameAlg)
        if seed and len(seed) != digsize:
            raise ValueError(
                f"invalid seed size, expected {digsize} but got {len(seed)}"
            )
        if not seed:
            seed = secrets.token_bytes(digsize)
        pub.unique.sym = _calculate_sym_unique(nameAlg, secret, seed)
        priv = cls(sensitiveType=TPM2_ALG.SYMCIPHER)
        priv.sensitive.bits = secret
        priv.seedValue = seed
        return (priv, pub)

    def _serialize(
        self,
        encoding: str,
        public: TPMT_PUBLIC,
        format: str = serialization.PrivateFormat.TraditionalOpenSSL,
        password: bytes = None,
    ):
        k = private_to_key(self, public)

        enc_alg = (
            serialization.NoEncryption()
            if password is None
            else serialization.BestAvailableEncryption(password)
        )

        return k.private_bytes(
            encoding=encoding, format=format, encryption_algorithm=enc_alg
        )

    def to_pem(self, public: TPMT_PUBLIC, password: bytes = None):
        """Encode the key as PEM encoded ASN.1.

        public(TPMT_PUBLIC): The corresponding public key.
        password(bytes): An optional password for encrypting the PEM with.

        Returns:
            Returns the PEM encoding as bytes.
        """

        return self._serialize(serialization.Encoding.PEM, public, password=password)

    def to_der(self, public: TPMT_PUBLIC):
        """Encode the key as DER encoded ASN.1.

        public(TPMT_PUBLIC): The corresponding public key.

        Returns:
            Returns the DER encoding as bytes.
        """

        return self._serialize(serialization.Encoding.DER, public)

    def to_ssh(self, public: TPMT_PUBLIC, password: bytes = None):
        """Encode the key as SSH format.

        public(TPMT_PUBLIC): The corresponding public key.
        password(bytes): An optional password for encrypting the PEM with.

        Returns:
            Returns the DER encoding as bytes.
        """

        return self._serialize(
            serialization.Encoding.PEM,
            public,
            format=serialization.PrivateFormat.OpenSSH,
            password=password,
        )


class TPMU_SENSITIVE_COMPOSITE(TPMU_OBJECT):
    pass


class TPMU_SCHEME_KEYEDHASH(TPMU_OBJECT):
    pass


class TPMT_RSA_DECRYPT(TPM_OBJECT):
    pass


class TPMT_TK_HASHCHECK(TPM_OBJECT):
    pass


class TPMT_HA(TPM_OBJECT):
    def __bytes__(self) -> bytes:
        """Returns the digest field as bytes.

        If the hashAlg field is TPM2_ALG.NULL, it returns
        bytes object of len 0.

        Return:
            The digest field as bytes.
        """
        if self.hashAlg == TPM2_ALG.NULL:
            return b""
        ds = _get_digest_size(self.hashAlg)
        return bytes(self.digest.sha512[0:ds])


class TPMU_HA(TPMU_OBJECT):
    pass


class TPMT_SIG_SCHEME(TPM_OBJECT):
    pass


class TPMU_SIGNATURE(TPMU_OBJECT):
    pass


class TPMT_SIGNATURE(TPM_OBJECT):
    def verify_signature(self, key, data, prehashed=False):
        """
        Verify a TPM generated signature against a key.

        Args:
            key (TPMT_PUBLIC, TPM2B_PUBLIC or bytes): The key to verify against, bytes for HMAC, the public part for asymmetric key.
            data (bytes): The signed data to verify or the digest if prehashed is True.
            prehashed: (bool): If True the data should be the digest of the signed data, defaults to False.

        Raises:
            :py:class:`cryptography.exceptions.InvalidSignature`: when the signature doesn't match the data.
        """
        _verify_signature(self, key, data, prehashed)

    def __bytes__(self):
        """Return the underlying bytes for the signature.

        For RSA and HMAC signatures return the signature bytes, for ECDSA return a ASN.1 encoded signature.

        Raises:
            TypeError: when the signature algorithm is unsupported.
        """
        return _get_signature_bytes(self)


class TPMU_SIG_SCHEME(TPMU_OBJECT):
    pass


class TPMT_TK_VERIFIED(TPM_OBJECT):
    pass


class TPM2B_TIMEOUT(TPM2B_SIMPLE_OBJECT):
    pass


class TPMT_TK_AUTH(TPM_OBJECT):
    pass


class TPM2B_OPERAND(TPM2B_SIMPLE_OBJECT):
    pass


class TPMS_SIG_SCHEME_RSASSA(TPM_OBJECT):
    pass


class TPMS_SIG_SCHEME_RSAPSS(TPM_OBJECT):
    pass


class TPMS_SIG_SCHEME_ECDSA(TPM_OBJECT):
    pass


class TPMS_SIG_SCHEME_SM2(TPM_OBJECT):
    pass


class TPMS_SIG_SCHEME_ECSCHNORR(TPM_OBJECT):
    pass


class TPMS_SIG_SCHEME_ECDAA(TPM_OBJECT):
    pass


class TPMS_SCHEME_HMAC(TPM_OBJECT):
    pass


class TSS2_OBJECT(TPM_OBJECT):
    pass


class TSS2_POLICY_PCR_SELECTIONS(TPM_OBJECT):
    pass


class TSS2_POLICY_PCR_SELECTION(TPM_OBJECT):
    pass


# Types present in the TPM 2.0 public structures but not previously materialized
# as Python classes.  Keeping every layout on a concrete class means the wire
# marshaler never needs a parallel object model.
class TPM2B_DERIVE(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_LABEL(TPM2B_SIMPLE_OBJECT):
    pass


class TPM2B_MAX_CAP_BUFFER(TPM2B_SIMPLE_OBJECT):
    pass


class TPML_ACT_DATA(TPML_OBJECT):
    pass


class TPML_PCRVALUES(TPML_OBJECT):
    pass


class TPML_TAGGED_POLICY(TPML_OBJECT):
    pass


class TPMS_ACT_DATA(TPM_OBJECT):
    pass


class TPMS_DERIVE(TPM_OBJECT):
    pass


class TPMS_NV_DIGEST_CERTIFY_INFO(TPM_OBJECT):
    pass


class TPMS_PCRVALUE(TPM_OBJECT):
    pass


class TPMS_TAGGED_POLICY(TPM_OBJECT):
    pass


class TPMU_ENCRYPTED_SECRET(TPMU_OBJECT):
    pass


class TPMU_NAME(TPMU_OBJECT):
    pass


class TPMU_SENSITIVE_CREATE(TPMU_OBJECT):
    pass


# Each public TPM class owns its ctypes fields and the metadata needed to
# expose them as Python values.  Declarations are ordered by their by-value
# dependencies; no parallel type registry is used.


def _define_sized_buffer(cls, capacity, field_name="buffer"):
    capacity = int(capacity)
    cls._define_fields(
        _TPMField("size", ctypes.c_uint16, readonly=True),
        _TPMField(field_name, ctypes.c_uint8 * capacity, size_from="size"),
    )


def _define_sized_object(cls, field_name, field_type):
    cls._define_fields(
        _TPMField("size", ctypes.c_uint16),
        _TPMField(field_name, field_type),
    )


def _define_tpml(cls, field_name, storage_type, capacity, element_type=None):
    capacity = int(capacity)
    cls._define_fields(
        _TPMField("count", ctypes.c_uint32),
        _TPMField(field_name, storage_type * capacity),
    )
    cls._element_type_ = element_type or storage_type


def _define_ticket(cls):
    cls._define_fields(
        _TPMField("tag", ctypes.c_uint16, public_type=constants.TPM2_ST),
        _TPMField("hierarchy", ctypes.c_uint32, public_type=constants.TPM2_RH),
        _TPMField("digest", TPM2B_DIGEST),
    )


def _define_hash_scheme(cls):
    cls._define_fields(_TPMField("hashAlg", ctypes.c_uint16))


TPMS_SCHEME_HASH._define_fields(
    _TPMField("hashAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
)

TPMS_SCHEME_XOR._define_fields(
    _TPMField("hashAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("kdf", ctypes.c_uint16, public_type=constants.TPM2_ALG),
)

TPMS_EMPTY._define_fields(
    _TPMField("empty", ctypes.c_uint8 * 1),
)
TPMS_EMPTY._wire_empty_ = True

TPMU_SCHEME_KEYEDHASH._define_fields(
    _TPMField("hmac", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.HMAC,)),
    _TPMField("exclusiveOr", TPMS_SCHEME_XOR, selectors=(TPM2_ALG.XOR,)),
    _TPMField("null", TPMS_EMPTY, selectors=(TPM2_ALG.NULL,)),
)

TPMT_KEYEDHASH_SCHEME._define_fields(
    _TPMField("scheme", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("details", TPMU_SCHEME_KEYEDHASH, selector_from="scheme"),
)

TPMS_KEYEDHASH_PARMS._define_fields(
    _TPMField("scheme", TPMT_KEYEDHASH_SCHEME),
)

TPMU_SYM_KEY_BITS._define_fields(
    _TPMField("aes", ctypes.c_uint16, selectors=(TPM2_ALG.AES,)),
    _TPMField("sm4", ctypes.c_uint16, selectors=(TPM2_ALG.SM4,)),
    _TPMField("camellia", ctypes.c_uint16, selectors=(TPM2_ALG.CAMELLIA,)),
    _TPMField("sym", ctypes.c_uint16),
    _TPMField(
        "exclusiveOr",
        ctypes.c_uint16,
        public_type=constants.TPM2_ALG,
        selectors=(TPM2_ALG.XOR,),
    ),
    _TPMField("null", TPMS_EMPTY, selectors=(TPM2_ALG.NULL,)),
)

TPMU_SYM_MODE._define_fields(
    _TPMField(
        "aes",
        ctypes.c_uint16,
        public_type=constants.TPM2_ALG,
        selectors=(TPM2_ALG.AES,),
    ),
    _TPMField(
        "sm4",
        ctypes.c_uint16,
        public_type=constants.TPM2_ALG,
        selectors=(TPM2_ALG.SM4,),
    ),
    _TPMField(
        "camellia",
        ctypes.c_uint16,
        public_type=constants.TPM2_ALG,
        selectors=(TPM2_ALG.CAMELLIA,),
    ),
    _TPMField("sym", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("exclusiveOr", TPMS_EMPTY, selectors=(TPM2_ALG.XOR,)),
    _TPMField("null", TPMS_EMPTY, selectors=(TPM2_ALG.NULL,)),
)

TPMT_SYM_DEF_OBJECT._define_fields(
    _TPMField("algorithm", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField(
        "keyBits",
        TPMU_SYM_KEY_BITS,
        selector_from="algorithm",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
    _TPMField(
        "mode",
        TPMU_SYM_MODE,
        selector_from="algorithm",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
)

TPMS_SYMCIPHER_PARMS._define_fields(
    _TPMField("sym", TPMT_SYM_DEF_OBJECT),
)

TPMS_SCHEME_ECDAA._define_fields(
    _TPMField("hashAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("count", ctypes.c_uint16),
)

TPMU_ASYM_SCHEME._define_fields(
    _TPMField("ecdh", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.ECDH,)),
    _TPMField("ecmqv", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.ECMQV,)),
    _TPMField("rsassa", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.RSASSA,)),
    _TPMField("rsapss", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.RSAPSS,)),
    _TPMField("ecdsa", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.ECDSA,)),
    _TPMField("ecdaa", TPMS_SCHEME_ECDAA, selectors=(TPM2_ALG.ECDAA,)),
    _TPMField("sm2", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.SM2,)),
    _TPMField("ecschnorr", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.ECSCHNORR,)),
    _TPMField("rsaes", TPMS_EMPTY, selectors=(TPM2_ALG.RSAES,)),
    _TPMField("oaep", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.OAEP,)),
    _TPMField("anySig", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.RSA,)),
    _TPMField("null", TPMS_EMPTY, selectors=(TPM2_ALG.NULL,)),
)

TPMT_RSA_SCHEME._define_fields(
    _TPMField("scheme", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField(
        "details",
        TPMU_ASYM_SCHEME,
        selector_from="scheme",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
)

TPMS_RSA_PARMS._define_fields(
    _TPMField("symmetric", TPMT_SYM_DEF_OBJECT),
    _TPMField("scheme", TPMT_RSA_SCHEME),
    _TPMField("keyBits", ctypes.c_uint16),
    _TPMField("exponent", ctypes.c_uint32),
)

TPMT_ECC_SCHEME._define_fields(
    _TPMField("scheme", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField(
        "details",
        TPMU_ASYM_SCHEME,
        selector_from="scheme",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
)

TPMU_KDF_SCHEME._define_fields(
    _TPMField("mgf1", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.MGF1,)),
    _TPMField("kdf1_sp800_56a", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.KDF1_SP800_56A,)),
    _TPMField("kdf2", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.KDF2,)),
    _TPMField("kdf1_sp800_108", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.KDF1_SP800_108,)),
    _TPMField("null", TPMS_EMPTY, selectors=(TPM2_ALG.NULL,)),
)

TPMT_KDF_SCHEME._define_fields(
    _TPMField("scheme", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField(
        "details",
        TPMU_KDF_SCHEME,
        selector_from="scheme",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
)

TPMS_ECC_PARMS._define_fields(
    _TPMField("symmetric", TPMT_SYM_DEF_OBJECT),
    _TPMField("scheme", TPMT_ECC_SCHEME),
    _TPMField("curveID", ctypes.c_uint16, public_type=constants.TPM2_ECC_CURVE),
    _TPMField("kdf", TPMT_KDF_SCHEME),
)

TPMT_ASYM_SCHEME._define_fields(
    _TPMField("scheme", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField(
        "details",
        TPMU_ASYM_SCHEME,
        selector_from="scheme",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
)

TPMS_ASYM_PARMS._define_fields(
    _TPMField("symmetric", TPMT_SYM_DEF_OBJECT),
    _TPMField("scheme", TPMT_ASYM_SCHEME),
)

TPMU_PUBLIC_PARMS._define_fields(
    _TPMField("keyedHashDetail", TPMS_KEYEDHASH_PARMS, selectors=(TPM2_ALG.KEYEDHASH,)),
    _TPMField("symDetail", TPMS_SYMCIPHER_PARMS, selectors=(TPM2_ALG.SYMCIPHER,)),
    _TPMField("rsaDetail", TPMS_RSA_PARMS, selectors=(TPM2_ALG.RSA,)),
    _TPMField("eccDetail", TPMS_ECC_PARMS, selectors=(TPM2_ALG.ECC,)),
    _TPMField("asymDetail", TPMS_ASYM_PARMS),
)

TPMT_PUBLIC_PARMS._define_fields(
    _TPMField("type", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("parameters", TPMU_PUBLIC_PARMS, selector_from="type"),
)

_define_sized_buffer(TPM2B_NAME, 68, "name")

TPMT_SYM_DEF._define_fields(
    _TPMField("algorithm", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField(
        "keyBits",
        TPMU_SYM_KEY_BITS,
        selector_from="algorithm",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
    _TPMField(
        "mode",
        TPMU_SYM_MODE,
        selector_from="algorithm",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
)

_define_sized_buffer(TPM2B_DIGEST, 64)

_define_sized_buffer(TPM2B_PUBLIC_KEY_RSA, 512)

_define_sized_buffer(TPM2B_ECC_PARAMETER, 128)

TPMS_ECC_POINT._define_fields(
    _TPMField("x", TPM2B_ECC_PARAMETER),
    _TPMField("y", TPM2B_ECC_PARAMETER),
)

_define_sized_buffer(TPM2B_LABEL, 32)

TPMS_DERIVE._define_fields(
    _TPMField("label", TPM2B_LABEL),
    _TPMField("context", TPM2B_LABEL),
)

TPMU_PUBLIC_ID._define_fields(
    _TPMField("keyedHash", TPM2B_DIGEST, selectors=(TPM2_ALG.KEYEDHASH,)),
    _TPMField("sym", TPM2B_DIGEST, selectors=(TPM2_ALG.SYMCIPHER,)),
    _TPMField("rsa", TPM2B_PUBLIC_KEY_RSA, selectors=(TPM2_ALG.RSA,)),
    _TPMField("ecc", TPMS_ECC_POINT, selectors=(TPM2_ALG.ECC,)),
    _TPMField("derive", TPMS_DERIVE),
)

TPMT_PUBLIC._define_fields(
    _TPMField("type", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("nameAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("objectAttributes", ctypes.c_uint32, public_type=constants.TPMA_OBJECT),
    _TPMField("authPolicy", TPM2B_DIGEST),
    _TPMField("parameters", TPMU_PUBLIC_PARMS, selector_from="type"),
    _TPMField("unique", TPMU_PUBLIC_ID, selector_from="type"),
)

_define_sized_buffer(TPM2B_ATTEST, 2304, "attestationData")

_define_sized_buffer(TPM2B_CONTEXT_DATA, 5188)

_define_sized_buffer(TPM2B_CONTEXT_SENSITIVE, constants.TPM2_MAX.CONTEXT_SIZE)

TPMS_PCR_SELECTION._define_fields(
    _TPMField("hash", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("sizeofSelect", ctypes.c_uint8),
    _TPMField("pcrSelect", ctypes.c_uint8 * 4, length_from="sizeofSelect"),
)

_define_tpml(TPML_PCR_SELECTION, "pcrSelections", TPMS_PCR_SELECTION, 16)

_define_sized_buffer(TPM2B_DATA, 64)

TPMS_CREATION_DATA._define_fields(
    _TPMField("pcrSelect", TPML_PCR_SELECTION),
    _TPMField("pcrDigest", TPM2B_DIGEST),
    _TPMField("locality", ctypes.c_uint8, public_type=constants.TPMA_LOCALITY),
    _TPMField("parentNameAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("parentName", TPM2B_NAME),
    _TPMField("parentQualifiedName", TPM2B_NAME),
    _TPMField("outsideInfo", TPM2B_DATA),
)

_define_sized_object(TPM2B_CREATION_DATA, "creationData", TPMS_CREATION_DATA)

_define_sized_object(TPM2B_ECC_POINT, "point", TPMS_ECC_POINT)

_define_sized_buffer(TPM2B_ENCRYPTED_SECRET, 512, "secret")

_define_sized_buffer(TPM2B_EVENT, constants.TPM2_MAX.DIGEST_BUFFER)

_define_sized_buffer(TPM2B_ID_OBJECT, 132, "credential")

_define_sized_buffer(TPM2B_IV, 16)

_define_sized_buffer(TPM2B_MAX_BUFFER, constants.TPM2_MAX.DIGEST_BUFFER)

_define_sized_buffer(TPM2B_MAX_NV_BUFFER, constants.TPM2_MAX.NV_BUFFER_SIZE)

TPMS_NV_PUBLIC._define_fields(
    _TPMField("nvIndex", ctypes.c_uint32, public_type=constants.TPM2_RH),
    _TPMField("nameAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("attributes", ctypes.c_uint32, public_type=constants.TPMA_NV),
    _TPMField("authPolicy", TPM2B_DIGEST),
    _TPMField("dataSize", ctypes.c_uint16),
)

_define_sized_object(TPM2B_NV_PUBLIC, "nvPublic", TPMS_NV_PUBLIC)

_define_sized_buffer(TPM2B_PRIVATE, 1550)

_define_sized_buffer(TPM2B_PRIVATE_KEY_RSA, 1280)

_define_sized_buffer(TPM2B_PRIVATE_VENDOR_SPECIFIC, 1280)

_define_sized_object(TPM2B_PUBLIC, "publicArea", TPMT_PUBLIC)

_define_sized_buffer(TPM2B_SENSITIVE_DATA, 256)

_define_sized_buffer(TPM2B_SYM_KEY, 32)

TPMU_SENSITIVE_COMPOSITE._define_fields(
    _TPMField("rsa", TPM2B_PRIVATE_KEY_RSA, selectors=(TPM2_ALG.RSA,)),
    _TPMField("ecc", TPM2B_ECC_PARAMETER, selectors=(TPM2_ALG.ECC,)),
    _TPMField("bits", TPM2B_SENSITIVE_DATA, selectors=(TPM2_ALG.KEYEDHASH,)),
    _TPMField("sym", TPM2B_SYM_KEY, selectors=(TPM2_ALG.SYMCIPHER,)),
    _TPMField("any", TPM2B_PRIVATE_VENDOR_SPECIFIC),
)

TPMT_SENSITIVE._define_fields(
    _TPMField("sensitiveType", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("authValue", TPM2B_DIGEST),
    _TPMField("seedValue", TPM2B_DIGEST),
    _TPMField("sensitive", TPMU_SENSITIVE_COMPOSITE, selector_from="sensitiveType"),
)

_define_sized_object(TPM2B_SENSITIVE, "sensitiveArea", TPMT_SENSITIVE)

TPMS_SENSITIVE_CREATE._define_fields(
    _TPMField("userAuth", TPM2B_DIGEST),
    _TPMField("data", TPM2B_SENSITIVE_DATA),
)

_define_sized_object(TPM2B_SENSITIVE_CREATE, "sensitive", TPMS_SENSITIVE_CREATE)

_define_sized_buffer(TPM2B_TEMPLATE, 612)

TPMS_AC_OUTPUT._define_fields(
    _TPMField("tag", ctypes.c_uint32, public_type=constants.TPM_AT),
    _TPMField("data", ctypes.c_uint32),
)

_define_tpml(TPML_AC_CAPABILITIES, "acCapabilities", TPMS_AC_OUTPUT, 128)

_define_tpml(
    TPML_ALG,
    "algorithms",
    ctypes.c_uint16,
    constants.TPM2_MAX.ALG_LIST_SIZE,
    constants.TPM2_ALG,
)

TPMS_ALG_PROPERTY._define_fields(
    _TPMField("alg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("algProperties", ctypes.c_uint32, public_type=constants.TPMA_ALGORITHM),
)

_define_tpml(
    TPML_ALG_PROPERTY,
    "algProperties",
    TPMS_ALG_PROPERTY,
    constants.TPM2_MAX.CAP_ALGS,
)

_define_tpml(
    TPML_CC,
    "commandCodes",
    ctypes.c_uint32,
    constants.TPM2_MAX.CAP_CC,
    constants.TPM2_CC,
)

_define_tpml(
    TPML_CCA,
    "commandAttributes",
    ctypes.c_uint32,
    constants.TPM2_MAX.CAP_CC,
    constants.TPMA_CC,
)

_define_tpml(TPML_DIGEST, "digests", TPM2B_DIGEST, 8)

TPMU_HA._define_fields(
    _TPMField("sha", ctypes.c_uint8 * 20),
    _TPMField("sha1", ctypes.c_uint8 * 20, selectors=(TPM2_ALG.SHA1,)),
    _TPMField("sha256", ctypes.c_uint8 * 32, selectors=(TPM2_ALG.SHA256,)),
    _TPMField("sha384", ctypes.c_uint8 * 48, selectors=(TPM2_ALG.SHA384,)),
    _TPMField("sha512", ctypes.c_uint8 * 64, selectors=(TPM2_ALG.SHA512,)),
    _TPMField("sm3_256", ctypes.c_uint8 * 32, selectors=(TPM2_ALG.SM3_256,)),
)

TPMT_HA._define_fields(
    _TPMField("hashAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("digest", TPMU_HA, selector_from="hashAlg"),
)

_define_tpml(TPML_DIGEST_VALUES, "digests", TPMT_HA, 16)

_define_tpml(
    TPML_ECC_CURVE,
    "eccCurves",
    ctypes.c_uint16,
    508,
    constants.TPM2_ECC_CURVE,
)

_define_tpml(TPML_HANDLE, "handle", ctypes.c_uint32, 254, TPM2_HANDLE)

_define_tpml(TPML_INTEL_PTT_PROPERTY, "property", ctypes.c_uint32, 256)

TPMS_TAGGED_PCR_SELECT._define_fields(
    _TPMField("tag", ctypes.c_uint32, public_type=constants.TPM2_PT_PCR),
    _TPMField("sizeofSelect", ctypes.c_uint8),
    _TPMField("pcrSelect", ctypes.c_uint8 * 4, length_from="sizeofSelect"),
)

_define_tpml(TPML_TAGGED_PCR_PROPERTY, "pcrProperty", TPMS_TAGGED_PCR_SELECT, 84)

TPMS_TAGGED_PROPERTY._define_fields(
    _TPMField("property", ctypes.c_uint32, public_type=constants.TPM2_PT),
    _TPMField("value", ctypes.c_uint32),
)

_define_tpml(TPML_TAGGED_TPM_PROPERTY, "tpmProperty", TPMS_TAGGED_PROPERTY, 127)

TPMS_ALGORITHM_DESCRIPTION._define_fields(
    _TPMField("alg", ctypes.c_uint16),
    _TPMField("algProperties", ctypes.c_uint32),
)

TPMS_ALGORITHM_DETAIL_ECC._define_fields(
    _TPMField("curveID", ctypes.c_uint16, public_type=constants.TPM2_ECC_CURVE),
    _TPMField("keySize", ctypes.c_uint16),
    _TPMField("kdf", TPMT_KDF_SCHEME),
    _TPMField("sign", TPMT_ECC_SCHEME),
    _TPMField("p", TPM2B_ECC_PARAMETER),
    _TPMField("a", TPM2B_ECC_PARAMETER),
    _TPMField("b", TPM2B_ECC_PARAMETER),
    _TPMField("gX", TPM2B_ECC_PARAMETER),
    _TPMField("gY", TPM2B_ECC_PARAMETER),
    _TPMField("n", TPM2B_ECC_PARAMETER),
    _TPMField("h", TPM2B_ECC_PARAMETER),
)

TPMS_CERTIFY_INFO._define_fields(
    _TPMField("name", TPM2B_NAME),
    _TPMField("qualifiedName", TPM2B_NAME),
)

TPMS_CREATION_INFO._define_fields(
    _TPMField("objectName", TPM2B_NAME),
    _TPMField("creationHash", TPM2B_DIGEST),
)

TPMS_QUOTE_INFO._define_fields(
    _TPMField("pcrSelect", TPML_PCR_SELECTION),
    _TPMField("pcrDigest", TPM2B_DIGEST),
)

TPMS_COMMAND_AUDIT_INFO._define_fields(
    _TPMField("auditCounter", ctypes.c_uint64),
    _TPMField("digestAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("auditDigest", TPM2B_DIGEST),
    _TPMField("commandDigest", TPM2B_DIGEST),
)

TPMS_SESSION_AUDIT_INFO._define_fields(
    _TPMField("exclusiveSession", ctypes.c_uint8),
    _TPMField("sessionDigest", TPM2B_DIGEST),
)

TPMS_CLOCK_INFO._define_fields(
    _TPMField("clock", ctypes.c_uint64),
    _TPMField("resetCount", ctypes.c_uint32),
    _TPMField("restartCount", ctypes.c_uint32),
    _TPMField("safe", ctypes.c_uint8),
)

TPMS_TIME_INFO._define_fields(
    _TPMField("time", ctypes.c_uint64),
    _TPMField("clockInfo", TPMS_CLOCK_INFO),
)

TPMS_TIME_ATTEST_INFO._define_fields(
    _TPMField("time", TPMS_TIME_INFO),
    _TPMField("firmwareVersion", ctypes.c_uint64),
)

TPMS_NV_CERTIFY_INFO._define_fields(
    _TPMField("indexName", TPM2B_NAME),
    _TPMField("offset", ctypes.c_uint16),
    _TPMField("nvContents", TPM2B_MAX_NV_BUFFER),
)

TPMU_ATTEST._define_fields(
    _TPMField(
        "certify", TPMS_CERTIFY_INFO, selectors=(constants.TPM2_ST.ATTEST_CERTIFY,)
    ),
    _TPMField(
        "creation", TPMS_CREATION_INFO, selectors=(constants.TPM2_ST.ATTEST_CREATION,)
    ),
    _TPMField("quote", TPMS_QUOTE_INFO, selectors=(constants.TPM2_ST.ATTEST_QUOTE,)),
    _TPMField(
        "commandAudit",
        TPMS_COMMAND_AUDIT_INFO,
        selectors=(constants.TPM2_ST.ATTEST_COMMAND_AUDIT,),
    ),
    _TPMField(
        "sessionAudit",
        TPMS_SESSION_AUDIT_INFO,
        selectors=(constants.TPM2_ST.ATTEST_SESSION_AUDIT,),
    ),
    _TPMField(
        "time", TPMS_TIME_ATTEST_INFO, selectors=(constants.TPM2_ST.ATTEST_TIME,)
    ),
    _TPMField("nv", TPMS_NV_CERTIFY_INFO, selectors=(constants.TPM2_ST.ATTEST_NV,)),
)

TPMS_ATTEST._define_fields(
    _TPMField("magic", ctypes.c_uint32, public_type=constants.TPM2_GENERATED),
    _TPMField("type", ctypes.c_uint16, public_type=constants.TPM2_ST),
    _TPMField("qualifiedSigner", TPM2B_NAME),
    _TPMField("extraData", TPM2B_DATA),
    _TPMField("clockInfo", TPMS_CLOCK_INFO),
    _TPMField("firmwareVersion", ctypes.c_uint64),
    _TPMField("attested", TPMU_ATTEST, selector_from="type"),
)

TPMS_AUTH_COMMAND._define_fields(
    _TPMField("sessionHandle", ctypes.c_uint32, public_type=TPM2_HANDLE),
    _TPMField("nonce", TPM2B_DIGEST),
    _TPMField("sessionAttributes", ctypes.c_uint8, public_type=constants.TPMA_SESSION),
    _TPMField("hmac", TPM2B_DIGEST),
)

TPMS_AUTH_RESPONSE._define_fields(
    _TPMField("nonce", TPM2B_DIGEST),
    _TPMField("sessionAttributes", ctypes.c_uint8, public_type=constants.TPMA_SESSION),
    _TPMField("hmac", TPM2B_DIGEST),
)

TPMS_TAGGED_POLICY._define_fields(
    _TPMField("handle", ctypes.c_uint32, public_type=TPM2_HANDLE),
    _TPMField("policyHash", TPMT_HA),
)

_define_tpml(TPML_TAGGED_POLICY, "policies", TPMS_TAGGED_POLICY, 14)

TPMS_ACT_DATA._define_fields(
    _TPMField("handle", ctypes.c_uint32, public_type=TPM2_HANDLE),
    _TPMField("timeout", ctypes.c_uint32),
    _TPMField("attributes", ctypes.c_uint32, public_type=constants.TPMA_ACT),
)

_define_tpml(TPML_ACT_DATA, "actData", TPMS_ACT_DATA, 84)

_define_sized_buffer(TPM2B_MAX_CAP_BUFFER, constants.TPM2_MAX.CAP_BUFFER)

TPMU_CAPABILITIES._define_fields(
    _TPMField("algorithms", TPML_ALG_PROPERTY, selectors=(constants.TPM2_CAP.ALGS,)),
    _TPMField("handles", TPML_HANDLE, selectors=(constants.TPM2_CAP.HANDLES,)),
    _TPMField("command", TPML_CCA, selectors=(constants.TPM2_CAP.COMMANDS,)),
    _TPMField("ppCommands", TPML_CC, selectors=(constants.TPM2_CAP.PP_COMMANDS,)),
    _TPMField("auditCommands", TPML_CC, selectors=(constants.TPM2_CAP.AUDIT_COMMANDS,)),
    _TPMField("assignedPCR", TPML_PCR_SELECTION, selectors=(constants.TPM2_CAP.PCRS,)),
    _TPMField(
        "tpmProperties",
        TPML_TAGGED_TPM_PROPERTY,
        selectors=(constants.TPM2_CAP.TPM_PROPERTIES,),
    ),
    _TPMField(
        "pcrProperties",
        TPML_TAGGED_PCR_PROPERTY,
        selectors=(constants.TPM2_CAP.PCR_PROPERTIES,),
    ),
    _TPMField("eccCurves", TPML_ECC_CURVE, selectors=(constants.TPM2_CAP.ECC_CURVES,)),
    _TPMField(
        "authPolicies",
        TPML_TAGGED_POLICY,
        selectors=(constants.TPM2_CAP.AUTH_POLICIES,),
    ),
    _TPMField("actData", TPML_ACT_DATA, selectors=(constants.TPM2_CAP.ACT,)),
    _TPMField(
        "vendor", TPM2B_MAX_CAP_BUFFER, selectors=(constants.TPM2_CAP.VENDOR_PROPERTY,)
    ),
)

TPMS_CAPABILITY_DATA._define_fields(
    _TPMField("capability", ctypes.c_uint32, public_type=constants.TPM2_CAP),
    _TPMField("data", TPMU_CAPABILITIES, selector_from="capability"),
)

TPMS_CONTEXT._define_fields(
    _TPMField("sequence", ctypes.c_uint64),
    _TPMField("savedHandle", ctypes.c_uint32, public_type=TPM2_HANDLE),
    _TPMField("hierarchy", ctypes.c_uint32, public_type=constants.TPM2_RH),
    _TPMField("contextBlob", TPM2B_CONTEXT_DATA),
)

TPMS_CONTEXT_DATA._define_fields(
    _TPMField("integrity", TPM2B_DIGEST),
    _TPMField("encrypted", TPM2B_CONTEXT_SENSITIVE),
)

TPMS_ID_OBJECT._define_fields(
    _TPMField("integrityHMAC", TPM2B_DIGEST),
    _TPMField("encIdentity", TPM2B_DIGEST),
)

TPMS_NV_PIN_COUNTER_PARAMETERS._define_fields(
    _TPMField("pinCount", ctypes.c_uint32),
    _TPMField("pinLimit", ctypes.c_uint32),
)

TPMS_PCR_SELECT._define_fields(
    _TPMField("sizeofSelect", ctypes.c_uint8),
    _TPMField("pcrSelect", ctypes.c_uint8 * 4, length_from="sizeofSelect"),
)

TPMS_SIGNATURE_ECC._define_fields(
    _TPMField("hash", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("signatureR", TPM2B_ECC_PARAMETER),
    _TPMField("signatureS", TPM2B_ECC_PARAMETER),
)

TPMS_SIGNATURE_RSA._define_fields(
    _TPMField("hash", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("sig", TPM2B_PUBLIC_KEY_RSA),
)

_define_ticket(TPMT_TK_CREATION)

_define_sized_buffer(TPM2B_AUTH, 64)

_define_sized_buffer(TPM2B_NONCE, 64)

TPMT_RSA_DECRYPT._define_fields(
    _TPMField("scheme", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField(
        "details",
        TPMU_ASYM_SCHEME,
        selector_from="scheme",
        empty_selectors=(TPM2_ALG.ERROR,),
    ),
)

_define_ticket(TPMT_TK_HASHCHECK)

TPMU_SIG_SCHEME._define_fields(
    _TPMField("rsassa", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.RSASSA,)),
    _TPMField("rsapss", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.RSAPSS,)),
    _TPMField("ecdsa", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.ECDSA,)),
    _TPMField("ecdaa", TPMS_SCHEME_ECDAA, selectors=(TPM2_ALG.ECDAA,)),
    _TPMField("sm2", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.SM2,)),
    _TPMField("ecschnorr", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.ECSCHNORR,)),
    _TPMField("hmac", TPMS_SCHEME_HASH, selectors=(TPM2_ALG.HMAC,)),
    _TPMField("any", TPMS_SCHEME_HASH),
    _TPMField("null", TPMS_EMPTY, selectors=(TPM2_ALG.NULL,)),
)

TPMT_SIG_SCHEME._define_fields(
    _TPMField("scheme", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("details", TPMU_SIG_SCHEME, selector_from="scheme"),
)

TPMU_SIGNATURE._define_fields(
    _TPMField("rsassa", TPMS_SIGNATURE_RSA, selectors=(TPM2_ALG.RSASSA,)),
    _TPMField("rsapss", TPMS_SIGNATURE_RSA, selectors=(TPM2_ALG.RSAPSS,)),
    _TPMField("ecdsa", TPMS_SIGNATURE_ECC, selectors=(TPM2_ALG.ECDSA,)),
    _TPMField("ecdaa", TPMS_SIGNATURE_ECC, selectors=(TPM2_ALG.ECDAA,)),
    _TPMField("sm2", TPMS_SIGNATURE_ECC, selectors=(TPM2_ALG.SM2,)),
    _TPMField("ecschnorr", TPMS_SIGNATURE_ECC, selectors=(TPM2_ALG.ECSCHNORR,)),
    _TPMField("hmac", TPMT_HA, selectors=(TPM2_ALG.HMAC,)),
    _TPMField("any", TPMS_SCHEME_HASH),
    _TPMField("null", TPMS_EMPTY, selectors=(TPM2_ALG.NULL,)),
)

TPMT_SIGNATURE._define_fields(
    _TPMField("sigAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("signature", TPMU_SIGNATURE, selector_from="sigAlg"),
)

_define_ticket(TPMT_TK_VERIFIED)

_define_sized_buffer(TPM2B_TIMEOUT, 64)

_define_ticket(TPMT_TK_AUTH)

_define_sized_buffer(TPM2B_OPERAND, 64)

_define_hash_scheme(TPMS_SIG_SCHEME_RSASSA)

_define_hash_scheme(TPMS_SIG_SCHEME_RSAPSS)

_define_hash_scheme(TPMS_SIG_SCHEME_ECDSA)

_define_hash_scheme(TPMS_SIG_SCHEME_SM2)

_define_hash_scheme(TPMS_SIG_SCHEME_ECSCHNORR)

TPMS_SIG_SCHEME_ECDAA._define_fields(
    _TPMField("hashAlg", ctypes.c_uint16),
    _TPMField("count", ctypes.c_uint16),
)

_define_hash_scheme(TPMS_SCHEME_HMAC)

TSS2_OBJECT._define_fields(
    _TPMField("handle", ctypes.c_uint32, public_type=constants.ESYS_TR),
)

TSS2_POLICY_PCR_SELECTIONS._define_fields(
    _TPMField(
        "pcr_select",
        TPMS_PCR_SELECT,
        selectors=(constants.TSS2_POLICY_PCR_SELECTOR.PCR_SELECT,),
    ),
    _TPMField(
        "pcr_selection",
        TPML_PCR_SELECTION,
        selectors=(constants.TSS2_POLICY_PCR_SELECTOR.PCR_SELECTION,),
    ),
)

TSS2_POLICY_PCR_SELECTION._define_fields(
    _TPMField("type", ctypes.c_int32, public_type=constants.TSS2_POLICY_PCR_SELECTOR),
    _TPMField("selections", TSS2_POLICY_PCR_SELECTIONS),
)

_define_sized_buffer(TPM2B_DERIVE, 68)

TPMS_PCRVALUE._define_fields(
    _TPMField("pcr", ctypes.c_uint32),
    _TPMField("hashAlg", ctypes.c_uint16, public_type=constants.TPM2_ALG),
    _TPMField("digest", TPMU_HA, selector_from="hashAlg"),
)

_define_tpml(TPML_PCRVALUES, "pcrs", TPMS_PCRVALUE, 512)

TPMS_NV_DIGEST_CERTIFY_INFO._define_fields(
    _TPMField("indexName", TPM2B_NAME),
    _TPMField("nvDigest", TPM2B_DIGEST),
)

TPMU_ENCRYPTED_SECRET._define_fields(
    _TPMField("ecc", ctypes.c_uint8 * 260),
    _TPMField("rsa", ctypes.c_uint8 * 512),
    _TPMField("symmetric", ctypes.c_uint8 * 66),
    _TPMField("keyedHash", ctypes.c_uint8 * 66),
)

TPMU_NAME._define_fields(
    _TPMField("digest", TPMT_HA),
    _TPMField("handle", ctypes.c_uint32, public_type=TPM2_HANDLE),
)

TPMU_SENSITIVE_CREATE._define_fields(
    _TPMField("create", ctypes.c_uint8 * 256),
    _TPMField("derive", TPMS_DERIVE),
)
