# -*- coding: utf-8 -*-
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

from odoo import fields

MICROS_FACTOR = Decimal('1000000')
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1


def micros_to_decimal(micros, quantum='0.01'):
    """Convert exact 64-bit integer micros to a quantized Decimal."""
    if micros is None or micros is False:
        return Decimal('0.00')
    val = Decimal(int(micros)) / MICROS_FACTOR
    if quantum:
        return val.quantize(Decimal(quantum), rounding=ROUND_HALF_UP)
    return val


def micros_to_monetary(micros, quantum='0.01'):
    """Convert exact 64-bit integer micros to float suitable for Odoo Monetary storage."""
    return float(micros_to_decimal(micros, quantum=quantum))


def monetary_to_micros(amount):
    """Convert a Monetary float/Decimal/str amount to exact 64-bit integer micros without float multiplication drift."""
    if amount is None or amount is False or amount == '':
        return 0
    try:
        dec = amount if isinstance(amount, Decimal) else Decimal(str(amount))
    except (InvalidOperation, ValueError, TypeError):
        return 0
    result = int((dec * MICROS_FACTOR).to_integral_value(rounding=ROUND_HALF_UP))
    if result < INT64_MIN or result > INT64_MAX:
        raise ValueError(f'Micros value {result} exceeds signed 64-bit BIGINT range.')
    return result


class BigIntField(fields.Integer):
    """Signed 64-bit PostgreSQL BIGINT field for Odoo 18.

    Odoo's stock ``fields.Integer`` maps to PostgreSQL ``int4`` (32-bit, ±2.14B),
    which overflows integer micros above $2,147.48. ``BigIntField`` maps directly
    to PostgreSQL ``int8`` (BIGINT, ±9.22e12 currency units at 6 decimal places).
    """

    type = 'integer'
    column_type = ('int8', 'int8')
    column_cast_from = ('int2', 'int4', 'int8', 'numeric', 'float8')

    def convert_to_cache(self, value, record, validate=True):
        if value is None or value is False or value == '':
            return 0
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, (int, Decimal)):
            int_val = int(value)
        elif isinstance(value, float):
            int_val = int(Decimal(str(value)).to_integral_value(rounding=ROUND_HALF_UP))
        elif isinstance(value, str):
            int_val = int(value.strip())
        else:
            int_val = int(value)
        if int_val < INT64_MIN or int_val > INT64_MAX:
            raise ValueError(f'Value {int_val} is out of signed 64-bit BIGINT range.')
        return int_val

    def convert_to_column(self, value, record, values=None, validate=True):
        if value is None or value is False:
            return 0
        return self.convert_to_cache(value, record, validate=validate)


# Alias for readability when declaring monetary micros columns.
MicrosInteger = BigIntField
