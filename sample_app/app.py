   # test change
import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

@app.route("/user")
def get_user():
    name = request.args.get("name")
    db = sqlite3.connect("users.db")
    rows = db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()
    return str(rows)

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
