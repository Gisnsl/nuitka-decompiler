"""Second fixture source: language edge cases for decompiler testing.

Source only -- the coordinator builds this (module/standalone/onefile)
via tools/build_fixtures.py.  Running it directly must be deterministic
and print a stable transcript so behavioral equivalence can be diffed.
"""

import asyncio
import functools

GREETING_AR = "السلام عليكم ورحمة الله"
MIXED_TEXT = "نص عربي مع English و123 وأرقام ٤٥٦"
EMOJI_TEXT = "تجربة 🧪✨"


def traced(label):
    """Decorator factory: wraps a function and records calls."""

    def decorator(func):
        calls = []

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            calls.append((args, tuple(sorted(kwargs.items()))))
            result = func(*args, **kwargs)
            return (label, result, len(calls))

        wrapper.calls = calls
        return wrapper

    return decorator


def make_counter(start=0, step=1):
    """Closure over mutable state (nonlocal)."""
    value = start

    def advance():
        nonlocal value
        value += step
        return value

    def peek():
        return value

    return advance, peek


def fibonacci(limit):
    """Generator with yield."""
    a, b = 0, 1
    while a < limit:
        yield a
        a, b = b, a + b


def read_values():
    """Generator with yield from and a return value."""
    yield from range(3)
    yield "أخير"
    return "انتهى"


async def fetch_value(name, delay=0):
    """Coroutine: async def + await."""
    await asyncio.sleep(delay)
    return f"قيمة:{name}"


async def gather_values():
    results = await asyncio.gather(fetch_value("أ"), fetch_value("ب"))
    return results


@traced("حساب")
def power(base, exponent=2):
    return base**exponent


def comprehensions(numbers):
    squares = [n * n for n in numbers if n % 2 == 0]
    mapping = {n: n * n for n in numbers}
    unique = {n % 3 for n in numbers}
    total = sum(n for n in numbers)
    nested = [[x * y for y in range(1, 4)] for x in numbers[:2]]
    return squares, mapping, sorted(unique), total, nested


def format_report(name, score, ratio):
    return f"{name!r}: score={score:04d} ratio={ratio:.2%} hex={score:#x} {GREETING_AR}"


def nested_exceptions(value):
    try:
        try:
            if value < 0:
                raise ValueError("قيمة سالبة")
            return 100 // value
        except ZeroDivisionError:
            raise RuntimeError("قسمة على صفر") from None
        except ValueError as exc:
            return f"خطأ: {exc}"
    except RuntimeError as exc:
        return f"استثناء متداخل: {exc}"
    finally:
        pass


def classify_match(value):
    match value:
        case 0:
            return "صفر"
        case [first, *rest]:
            return f"قائمة تبدأ بـ{first} وباقيها {len(rest)}"
        case {"نوع": kind}:
            return f"قاموس نوعه {kind}"
        case _:
            return "أخرى"


class Shape:
    """Base class with a property and dunder methods."""

    def __init__(self, name):
        self._name = name

    @property
    def name(self):
        return self._name

    def area(self):
        raise NotImplementedError

    def __repr__(self):
        return f"Shape({self._name!r})"


class Rectangle(Shape):
    def __init__(self, width, height):
        super().__init__("مستطيل")
        self.width = width
        self.height = height

    def area(self):
        return self.width * self.height


def main():
    print(GREETING_AR)
    print(MIXED_TEXT)
    print(EMOJI_TEXT)
    advance, peek = make_counter(10, 5)
    print(advance(), advance(), peek())
    print(list(fibonacci(30)))
    print(list(read_values()))
    print(asyncio.run(gather_values()))
    print(power(3), power(2, exponent=10))
    print(comprehensions([1, 2, 3, 4, 5]))
    print(format_report("أحمد", 42, 0.875))
    print(nested_exceptions(4), nested_exceptions(0), nested_exceptions(-1))
    print(classify_match(0), classify_match([7, 8, 9]), classify_match({"نوع": "أ"}))
    rect = Rectangle(3, 4)
    print(rect.name, rect.area(), repr(rect))
    values = {"مفتاح": [1, 2], "آخر": (True, None, 3.25)}
    print(sorted(values), values["آخر"])


if __name__ == "__main__":
    main()
