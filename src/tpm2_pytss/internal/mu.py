# SPDX-License-Identifier: BSD-2
"""TPM 2.0 wire marshaling over the public ``ctypes`` classes."""

import ctypes

from ..constants import TSS2_RC


def _bad_value():
    from ..TSS2_Exception import TSS2_Exception

    return TSS2_Exception(TSS2_RC.MU_RC_BAD_VALUE)


def _insufficient_buffer():
    from ..TSS2_Exception import TSS2_Exception

    return TSS2_Exception(TSS2_RC.MU_RC_INSUFFICIENT_BUFFER)


class _Reader:
    def __init__(self, buffer):
        self.buffer = memoryview(buffer)
        self.offset = 0

    def read(self, size):
        end = self.offset + size
        if end > len(self.buffer):
            raise _insufficient_buffer()
        value = self.buffer[self.offset : end]
        self.offset = end
        return value


def _public_types():
    # Imported lazily because types.py imports this module to expose marshal().
    from .. import types

    return types


def _resolve_type(type_ref):
    types = _public_types()
    if isinstance(type_ref, types.TPM_BASE_OBJECT):
        clazz = type(type_ref)
        if "_fields_" in clazz.__dict__:
            return clazz
    if isinstance(type_ref, type) and issubclass(type_ref, types.TPM_BASE_OBJECT):
        if "_fields_" in type_ref.__dict__:
            return type_ref
    if isinstance(type_ref, str):
        clazz = getattr(types, type_ref, None)
        if (
            isinstance(clazz, type)
            and issubclass(clazz, types.TPM_BASE_OBJECT)
            and "_fields_" in clazz.__dict__
        ):
            return clazz
    raise RuntimeError(f"No marshal function found for {type_ref}")


def _is_primitive(ctype):
    return isinstance(ctype, type) and issubclass(ctype, ctypes._SimpleCData)


def _primitive_signed(ctype):
    return ctype(-1).value == -1


def _marshal_value(ctype, value, *, selector=None, count=None):
    types = _public_types()
    if _is_primitive(ctype):
        return int(value).to_bytes(
            ctypes.sizeof(ctype), "big", signed=_primitive_signed(ctype)
        )
    if isinstance(ctype, type) and issubclass(ctype, ctypes.Array):
        length = len(value) if count is None else count
        return b"".join(
            _marshal_value(ctype._type_, value[index]) for index in range(length)
        )
    if isinstance(ctype, type) and issubclass(ctype, types.TPMU_OBJECT):
        if selector is None:
            raise RuntimeError(f"selector required for {ctype.__name__}")
        return _marshal_union(ctype, value, selector)
    if isinstance(ctype, type) and issubclass(ctype, types.TPM_OBJECT):
        return _marshal_record(ctype, value)
    raise RuntimeError(f"No marshal function found for {ctype}")


def _marshal_union(union_type, value, selector):
    field = union_type._select_field(selector)
    if field is None:
        raise _bad_value()
    return _marshal_value(field.ctype, value._raw_field(field.name))


def _marshal_record(record_type, value):
    fields = record_type._fields_

    if getattr(record_type, "_wire_empty_", False):
        return b""

    if fields and fields[0][0] == "size":
        payload_name, payload_type = fields[1]
        payload_value = value._raw_field(payload_name)
        if issubclass(payload_type, ctypes.Array):
            payload = _marshal_value(payload_type, payload_value, count=int(value.size))
        else:
            payload = _marshal_value(payload_type, payload_value)
        return len(payload).to_bytes(2, "big") + payload

    if fields and fields[0][0] == "count":
        count = int(value.count)
        payload_name, payload_type = fields[1]
        payload_value = value._raw_field(payload_name)
        return count.to_bytes(4, "big") + _marshal_value(
            payload_type, payload_value, count=count
        )

    output = bytearray()
    for field_name, field_type in fields:
        field = getattr(record_type, field_name)
        field_value = value._raw_field(field_name)
        length_from = field.length_from
        if length_from is not None:
            output.extend(
                _marshal_value(
                    field_type,
                    field_value,
                    count=int(getattr(value, length_from)),
                )
            )
            continue
        selector_name = field.selector_from
        if selector_name is not None:
            output.extend(
                _marshal_union(
                    field_type,
                    field_value,
                    getattr(value, selector_name),
                )
            )
            continue
        output.extend(_marshal_value(field_type, field_value))
    return bytes(output)


def marshal(value, type_ref=None, selector=None) -> bytes:
    """Marshal a public TPM value using metadata stored on its class."""

    try:
        clazz = _resolve_type(type_ref if type_ref is not None else value)
    except RuntimeError:
        name = type_ref.__name__ if isinstance(type_ref, type) else type_ref
        raise RuntimeError(f"No marshal function found for {name}") from None
    return _marshal_value(clazz, value, selector=selector)


def _unmarshal_value(ctype, reader, *, selector=None, count=None):
    types = _public_types()
    if _is_primitive(ctype):
        return int.from_bytes(
            reader.read(ctypes.sizeof(ctype)),
            "big",
            signed=_primitive_signed(ctype),
        )
    if isinstance(ctype, type) and issubclass(ctype, ctypes.Array):
        length = ctype._length_ if count is None else count
        return [_unmarshal_value(ctype._type_, reader) for _ in range(length)]
    if isinstance(ctype, type) and issubclass(ctype, types.TPMU_OBJECT):
        if selector is None:
            raise RuntimeError(f"selector required for {ctype.__name__}")
        return _unmarshal_union(ctype, reader, selector)
    if isinstance(ctype, type) and issubclass(ctype, types.TPM_OBJECT):
        return _unmarshal_record(ctype, reader)
    raise RuntimeError(f"No unmarshal function found for {ctype}")


def _assign_value(owner, field_name, field_type, value):
    field = getattr(type(owner), field_name)
    field.assign(owner, value, internal=True)


def _unmarshal_union(union_type, reader, selector):
    field = union_type._select_field(selector)
    if field is None:
        raise _bad_value()
    result = union_type()
    value = _unmarshal_value(field.ctype, reader)
    _assign_value(result, field.name, field.ctype, value)
    return result


def _unmarshal_record(record_type, reader):
    result = record_type()
    fields = record_type._fields_

    if getattr(record_type, "_wire_empty_", False):
        return result

    if fields and fields[0][0] == "size":
        size = int.from_bytes(reader.read(2), "big")
        payload_reader = _Reader(reader.read(size))
        payload_name, payload_type = fields[1]
        if issubclass(payload_type, ctypes.Array):
            value = _unmarshal_value(payload_type, payload_reader, count=size)
        else:
            value = _unmarshal_value(payload_type, payload_reader)
        _assign_value(result, payload_name, payload_type, value)
        record_type.size.raw_set(result, size)
        return result

    if fields and fields[0][0] == "count":
        count = int.from_bytes(reader.read(4), "big")
        payload_name, payload_type = fields[1]
        if count > payload_type._length_:
            raise _bad_value()
        value = _unmarshal_value(payload_type, reader, count=count)
        _assign_value(result, payload_name, payload_type, value)
        record_type.count.raw_set(result, count)
        return result

    for field_name, field_type in fields:
        field = getattr(record_type, field_name)
        length_from = field.length_from
        selector_name = field.selector_from
        if selector_name is not None:
            value = _unmarshal_union(field_type, reader, getattr(result, selector_name))
        elif length_from is not None:
            value = _unmarshal_value(
                field_type, reader, count=int(getattr(result, length_from))
            )
        else:
            value = _unmarshal_value(field_type, reader)
        _assign_value(result, field_name, field_type, value)
    return result


def unmarshal(buffer, type_ref, selector=None):
    """Unmarshal one public TPM value and return it with the byte count."""

    try:
        clazz = _resolve_type(type_ref)
    except RuntimeError:
        name = type_ref.__name__ if isinstance(type_ref, type) else type_ref
        raise RuntimeError(f"No unmarshal function found for {name}") from None
    reader = _Reader(buffer)
    value = _unmarshal_value(clazz, reader, selector=selector)
    return value, reader.offset
