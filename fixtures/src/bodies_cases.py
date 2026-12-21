"""Body-focused fixture: deterministic functions with real bodies.

Source only -- built (module/standalone/onefile) via
tools/build_fixtures.py.  Running it directly must print a stable,
deterministic transcript (no time/random/async) so behavioral
equivalence of recovered bodies can be diffed exactly.
"""

import json
import math

GREETING_AR = "أهلاً وسهلاً بكم في اختبار الأجسام"
FACTOR = 7
PRICES = {"تفاح": 3, "موز": 2, "تمر": 12}
WORDS = ["سلام", "نور", "قمر", "شمس"]


def arithmetic(a, b):
    total = a + b
    diff = a - b
    product = a * b
    quotient = a / b if b != 0 else 0.0
    remainder = a % b if b != 0 else a
    power = a ** 2
    return total, diff, product, quotient, remainder, power


def compare_all(x, y):
    results = []
    results.append(x < y)
    results.append(x <= y)
    results.append(x == y)
    results.append(x != y)
    results.append(x > y)
    results.append(x >= y)
    results.append(x < y < 100)
    return results


def grade(score):
    if score >= 90:
        return "ممتاز"
    elif score >= 75:
        return "جيد جداً"
    elif score >= 60:
        return "جيد"
    elif score >= 50:
        return "مقبول"
    else:
        return "راسب"


def sign_label(number):
    if number > 0 and number % 2 == 0:
        return "موجب زوجي"
    elif number > 0:
        return "موجب فردي"
    elif number < 0 or number == -999:
        return "سالب"
    else:
        return "صفر"


def sum_evens(limit):
    total = 0
    count = 0
    for value in range(limit + 1):
        if value % 2 != 0:
            continue
        if value > 20:
            break
        total += value
        count += 1
    return total, count


def countdown_sum(start):
    total = 0
    current = start
    steps = []
    while current > 0:
        if current == 3:
            current -= 1
            continue
        steps.append(current)
        total += current
        current -= 1
        if len(steps) >= 10:
            break
    return total, steps


def nested_loops(rows, cols):
    grid = []
    for row in range(rows):
        line = []
        for col in range(cols):
            if row == col:
                line.append("X")
            else:
                line.append(str(row * cols + col))
        grid.append(" ".join(line))
    return grid


def safe_parse(text):
    try:
        value = int(text)
    except ValueError:
        return ("خطأ", text)
    except TypeError:
        return ("نوع خاطئ", None)
    else:
        return ("نجاح", value * 2)
    finally:
        pass


def divide_or_default(a, b, default=-1):
    try:
        result = a // b
    except ZeroDivisionError:
        return default
    return result


def word_stats(words):
    lengths = {}
    longest = ""
    for word in words:
        lengths[word] = len(word)
        if len(word) > len(longest):
            longest = word
    return lengths, longest, sum(lengths.values())


def transform_numbers(numbers):
    doubled = [n * 2 for n in numbers]
    evens = [n for n in numbers if n % 2 == 0]
    mapping = {n: n * n for n in numbers[:3]}
    unique_mods = sorted({n % 3 for n in numbers})
    return doubled, evens, mapping, unique_mods


def describe_value(value):
    if isinstance(value, bool):
        return "منطقي"
    if isinstance(value, int):
        return "عدد صحيح"
    if isinstance(value, float):
        return "عدد عشري"
    if isinstance(value, str):
        return "نص طوله %d" % len(value)
    if isinstance(value, (list, tuple)):
        return "تسلسل فيه %d عنصر" % len(value)
    if isinstance(value, dict):
        return "قاموس فيه %d مفتاح" % len(value)
    if value is None:
        return "لا شيء"
    return "غير معروف"


def make_greeting(name, title="أستاذ"):
    return "مرحباً %s %s، نورتنا" % (title, name)


def mixed_returns(flag):
    if flag == 0:
        return None
    if flag == 1:
        return True
    if flag == 2:
        return 3.25
    if flag == 3:
        return [1, "اثنان", 3.0]
    if flag == 4:
        return {"مفتاح": "قيمة", "عدد": 42}
    return (flag, "افتراضي")


class BankAccount:
    """حساب بنكي بسيط لاختبار أجسام الميثودات."""

    def __init__(self, owner, balance=0):
        self.owner = owner
        self.balance = balance
        self.history = []

    def deposit(self, amount):
        if amount <= 0:
            return "مبلغ غير صالح"
        self.balance += amount
        self.history.append(("إيداع", amount))
        return self.balance

    def withdraw(self, amount):
        if amount > self.balance:
            return "رصيد غير كافٍ"
        self.balance -= amount
        self.history.append(("سحب", amount))
        return self.balance

    def summary(self):
        return "%s: الرصيد %d بعد %d عملية" % (
            self.owner, self.balance, len(self.history))


class SavingsAccount(BankAccount):
    def __init__(self, owner, balance=0, rate=0.05):
        super().__init__(owner, balance)
        self.rate = rate

    def apply_interest(self):
        interest = int(self.balance * self.rate)
        self.balance += interest
        return interest


def main():
    print(GREETING_AR)
    print(arithmetic(17, 5))
    print(arithmetic(10, 0))
    print(compare_all(3, 7))
    print(compare_all(7, 7))
    print([grade(s) for s in (95, 80, 65, 50, 30)])
    print([sign_label(n) for n in (4, 3, -2, 0)])
    print(sum_evens(30))
    print(countdown_sum(8))
    for line in nested_loops(3, 4):
        print(line)
    print(safe_parse("21"))
    print(safe_parse("abc"))
    print(divide_or_default(100, 7))
    print(divide_or_default(100, 0))
    print(word_stats(WORDS))
    print(transform_numbers([1, 2, 3, 4, 5, 6]))
    for value in (True, 42, 2.5, "سلام", [1, 2], {"أ": 1}, None):
        print(describe_value(value))
    print(make_greeting("أحمد"))
    print(make_greeting("سارة", title="دكتورة"))
    for flag in range(6):
        print(mixed_returns(flag))
    account = SavingsAccount("أحمد الحراني", 1000)
    print(account.deposit(250))
    print(account.withdraw(100))
    print(account.withdraw(99999))
    print(account.deposit(-5))
    print(account.apply_interest())
    print(account.summary())
    print(json.dumps(PRICES, ensure_ascii=False, sort_keys=True))
    print(math.sqrt(144), math.floor(9.7), math.ceil(9.1))
    print(FACTOR * 6, len(GREETING_AR))


if __name__ == "__main__":
    main()
