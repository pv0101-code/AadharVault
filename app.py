from flask import Flask, render_template, request, redirect, url_for, session
import bcrypt
from database import get_user
from vault import store_aadhaar, retrieve_aadhaar
from database import insert_audit_log, get_audit_logs
from datetime import datetime


app = Flask(__name__)
app.secret_key = "aadhaar_vault_secret_key"


@app.route("/")
def home():
    return render_template("login.html")


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        user = get_user(username)

        if user:

            stored_password = user["password"]

            if bcrypt.checkpw(
                password.encode(),
                stored_password.encode()
            ):
                session["username"] = username
                session["role"] = user["role"]

                insert_audit_log(
                    username,
                    "User Logged In",
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                )

                return redirect(url_for("dashboard"))

        return "Invalid Username or Password"

    return render_template("login.html")

@app.route("/dashboard")
def dashboard():

    if "username" not in session:
        return redirect(url_for("login"))

    return """
    <h2>Aadhaar Secure Vault</h2>

    <a href="/store">Store Aadhaar</a><br><br>

    <a href="/retrieve">Retrieve Aadhaar</a><br><br>

    <a href="/logout">Logout</a>
    """

@app.route("/store", methods=["GET", "POST"])
def store():

    if "username" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":

        name = request.form["name"]
        aadhaar = request.form["aadhaar"]

        token = store_aadhaar(name, aadhaar)

        insert_audit_log(
            session["username"],
            f"Stored Aadhaar (Token: {token})",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )

        return f"""
        <h2>Aadhaar Stored Successfully! ✅</h2>

        <p><strong>Your Retrieval Token:</strong></p>

        <h1>{token}</h1>

        <p style="color:red;">
        Please save this token carefully.
        You will need it to retrieve the Aadhaar later.
        </p>

        <br>

        <a href="/dashboard">Back to Dashboard</a>
        """

    return render_template("store.html")

@app.route("/retrieve", methods=["GET", "POST"])
def retrieve():

    if "username" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":

        token = request.form["token"]

        result = retrieve_aadhaar(token)

        if result is None:
            return "<h2>Token Not Found!</h2><a href='/retrieve'>Try Again</a>"

        if result == "Data Integrity Check Failed!":
            return "<h2>Data Integrity Check Failed!</h2>"

        # Log only successful retrievals
        insert_audit_log(
            session["username"],
            f"Retrieved Aadhaar (Token: {token})",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )

        return f"""
        <h2>Aadhaar Retrieved Successfully</h2>

        <p><strong>Name:</strong> {result['name']}</p>

        <p><strong>Aadhaar:</strong> {result['aadhaar']}</p>

        <p><strong>Stored On:</strong> {result['timestamp']}</p>

        <br>

        <a href="/dashboard">Back to Dashboard</a>
        """

    return render_template("retrieve.html")

@app.route("/audit")
def audit():

    if "username" not in session:
        return redirect(url_for("login"))

    logs = get_audit_logs()

    return render_template(
        "audit.html",
        logs=logs
    )

@app.route("/logout")
def logout():

    insert_audit_log(
        session["username"],
        "User Logged Out",
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )

    session.clear()

    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)