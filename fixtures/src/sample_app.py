"""Sample application compiled with Nuitka for decompiler testing."""

import json
import math

GREETING = "مرحباً بالعالم"
NUMBERS = [1, 2, 3, 5, 8]
CONFIG = {"name": "sample", "retries": 3, "ratio": 1.5, "enabled": True}
TAGS = ("alpha", "beta")
UNIQUE = {10, 20, 30}
RAW = b"\x01\x02binary"


class Calculator:
    """A tiny calculator class."""

    def __init__(self, base):
        self.base = base

    def add(self, value):
        return self.base + value

    def describe(self):
        return f"Calculator(base={self.base})"


def classify(number):
    if number < 0:
        return "negative"
    elif number == 0:
        return "zero"
    else:
        return "positive"


def total(values):
    result = 0
    for value in values:
        result += value
    return result


def countdown(start):
    current = start
    seen = []
    while current > 0:
        seen.append(current)
        current -= 1
    return seen


def safe_divide(a, b):
    try:
        return a / b
    except ZeroDivisionError:
        return None


def main():
    calc = Calculator(40)
    print(GREETING)
    print(calc.add(2))
    print(classify(-5), classify(0), classify(7))
    print(total(NUMBERS))
    print(countdown(3))
    print(safe_divide(10, 2), safe_divide(1, 0))
    print(json.dumps(CONFIG, sort_keys=True))
    print(math.sqrt(16))


if __name__ == "__main__":
    main()
