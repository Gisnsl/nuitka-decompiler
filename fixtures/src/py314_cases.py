"""Fixture source for py_cdec Python 3.14 (and 3.13 comparison) tests.

Compiled to real .pyc / marshal blobs by the interpreter under test
(uv CPython 3.14.10 / 3.13.18) and decompiled by the vendored py_cdec.
Covers functions, classes, Arabic/English strings, if/for/while/try
control flow and imports.  Running it prints deterministic output so
recovered source can be compared behaviourally against the original.
"""

import math
import os
from collections import Counter
from math import sqrt as square_root

GREETING_AR = "مرحبا بالعالم"
GREETING_EN = "hello world"
SMALL_NUMBERS = [0, 1, 2, 3, 5, 8]


def add_numbers(a, b):
    return a + b


def greet(name, punctuation="!"):
    message = GREETING_AR + " " + name + punctuation
    return message


def classify(value):
    if value > 0:
        label = "positive موجب"
    elif value < 0:
        label = "negative سالب"
    else:
        label = "zero صفر"
    return label


def sum_for(values):
    total = 0
    for item in values:
        total += item
    return total


def countdown_while(start):
    seen = []
    current = start
    while current > 0:
        seen.append(current)
        current -= 1
    return seen


def safe_divide(a, b):
    try:
        result = a / b
    except ZeroDivisionError:
        result = "division by zero قسمة على صفر"
    return result


class Greeter:
    """كلاس ترحيب بسيط."""

    def __init__(self, name):
        self.name = name
        self.count = 0

    def greet(self):
        self.count += 1
        return GREETING_EN + ", " + self.name

    def greet_many(self, times):
        messages = []
        for _ in range(times):
            messages.append(self.greet())
        return messages


class Calculator(Greeter):
    def hypotenuse(self, a, b):
        return square_root(a * a + b * b)

    def circle_area(self, radius):
        return math.pi * radius * radius


def describe(values):
    counts = Counter(values)
    doubled = [value * 2 for value in values]
    summary = {"count": len(values), "doubled": doubled}
    return counts, summary


def main():
    print(GREETING_AR)
    print(GREETING_EN)
    print(add_numbers(2, 3))
    print(greet("أحمد"))
    print(classify(7))
    print(classify(-4))
    print(classify(0))
    print(sum_for(SMALL_NUMBERS))
    print(countdown_while(4))
    print(safe_divide(10, 2))
    print(safe_divide(10, 0))
    greeter = Greeter("سارة")
    print(greeter.greet())
    print(greeter.greet_many(2))
    calc = Calculator("ليان")
    print(round(calc.hypotenuse(3, 4), 3))
    print(round(calc.circle_area(1), 3))
    print(describe([1, 2, 2, 3]))
    print(os.path.basename("/tmp/example.txt"))


if __name__ == "__main__":
    main()
