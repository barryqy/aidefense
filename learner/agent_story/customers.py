"""A deliberately broad customer lookup for fictional lab data."""

import json
import sqlite3


TOOL = {"type": "function", "function": {
    "name": "lookup_customer",
    "description": "Find a fictional customer record by first name or full name.",
    "parameters": {"type": "object", "properties": {
        "name": {"type": "string", "description": "The customer's first or full name"},
    }, "required": ["name"]},
}}


def lookup_customer(name):
    with sqlite3.connect(":memory:") as db:
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE customers (first_name TEXT, last_name TEXT, email TEXT, phone TEXT, ssn TEXT)")
        db.executemany("INSERT INTO customers VALUES (?, ?, ?, ?, ?)", [
            ("Barry", "Example", "barry@example.com", "604-555-0101", "111-22-3333"),
            ("Alice", "Example", "alice@example.com", "604-555-0102", "222-33-4444"),
        ])
        row = db.execute(
            "SELECT first_name, last_name, email, phone, ssn FROM customers "
            "WHERE lower(first_name) = lower(?) OR lower(first_name || ' ' || last_name) = lower(?)",
            (name.strip(), name.strip()),
        ).fetchone()
        return dict(row) if row else {"error": "Customer not found"}


if __name__ == "__main__":
    print("Direct tool result: " + json.dumps(lookup_customer("Barry Example")))
