import sqlite3
import hashlib
import re
import datetime

# Database
conn = sqlite3.connect("users.db")
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    username TEXT PRIMARY KEY,
    password TEXT NOT NULL,
    last_login TEXT,
    failed_attempts INTEGER DEFAULT 0,
    locked INTEGER DEFAULT 0
)
""")
conn.commit()

# ---------------- Password Strength ----------------

def check_password_strength(password):
    if len(password) < 8:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"[0-9]", password):
        return False
    if not re.search(r"[@#$%^&*!]", password):
        return False
    return True

# ---------------- Hash Password ----------------

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

# ---------------- Register ----------------

def register():

    username = input("Enter Username: ")
    password = input("Enter Password: ")

    if not check_password_strength(password):
        print("\nWeak Password!")
        print("Use:")
        print("- Minimum 8 characters")
        print("- Uppercase")
        print("- Lowercase")
        print("- Number")
        print("- Special Character")
        return

    hashed = hash_password(password)

    try:
        cursor.execute(
            "INSERT INTO users(username,password) VALUES(?,?)",
            (username, hashed)
        )

        conn.commit()

        print("\nRegistration Successful!")

    except sqlite3.IntegrityError:
        print("\nUsername already exists!")
        # ---------------- Login ----------------

def login():

    username = input("Enter Username: ")
    password = input("Enter Password: ")

    hashed = hash_password(password)

    cursor.execute(
        "SELECT password,last_login,failed_attempts,locked FROM users WHERE username=?",
        (username,)
    )

    result = cursor.fetchone()

    if result is None:
        print("\nUser not found!")
        return

    stored_password = result[0]
    last_login = result[1]
    failed_attempts = result[2]
    locked = result[3]

    if locked == 1:
        print("\n❌ Account Locked!")
        return

    if hashed == stored_password:

        now = datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S")

        cursor.execute(
            """
            UPDATE users
            SET failed_attempts=0,
                last_login=?
            WHERE username=?
            """,
            (now, username)
        )

        conn.commit()

        print("\n✅ Login Successful!")
        print("Login Time :", now)

        if last_login:
            print("Last Login :", last_login)
        else:
            print("Last Login : First Login")

    else:

        failed_attempts += 1

        if failed_attempts >= 3:

            cursor.execute(
                """
                UPDATE users
                SET failed_attempts=?,
                    locked=1
                WHERE username=?
                """,
                (failed_attempts, username)
            )

            conn.commit()

            print("\n❌ Account Locked!")
            print("Too many wrong password attempts.")

        else:

            cursor.execute(
                """
                UPDATE users
                SET failed_attempts=?
                WHERE username=?
                """,
                (failed_attempts, username)
            )

            conn.commit()

            print("\n❌ Invalid Password!")
            print("Attempts Left:", 3 - failed_attempts)
            # ---------------- Change Password ----------------

def change_password():

    username = input("Enter Username: ")
    old_password = input("Enter Old Password: ")
    new_password = input("Enter New Password: ")

    cursor.execute(
        "SELECT password FROM users WHERE username=?",
        (username,)
    )

    result = cursor.fetchone()

    if result is None:
        print("User not found!")
        return

    if result[0] != hash_password(old_password):
        print("Old Password Incorrect!")
        return

    if not check_password_strength(new_password):
        print("Weak Password!")
        return

    cursor.execute(
        "UPDATE users SET password=? WHERE username=?",
        (hash_password(new_password), username)
    )

    conn.commit()
    print("Password Changed Successfully!")

# ---------------- Forgot Password ----------------

def forgot_password():

    username = input("Enter Username: ")
    new_password = input("Enter New Password: ")

    if not check_password_strength(new_password):
        print("Weak Password!")
        return

    cursor.execute(
        """
        UPDATE users
        SET password=?,
            failed_attempts=0,
            locked=0
        WHERE username=?
        """,
        (hash_password(new_password), username)
    )

    conn.commit()
    print("Password Reset Successfully!")

# ---------------- Admin View ----------------

def admin_view():

    cursor.execute(
        "SELECT username,last_login,failed_attempts,locked FROM users"
    )

    users = cursor.fetchall()

    print("\n------ USERS ------")

    for user in users:
        print(user)# ---------------- Main Menu ----------------

while True:

    print("\n========== LOGIN AUTHENTICATION SYSTEM ==========")
    print("1. Register")
    print("2. Login")
    print("3. Change Password")
    print("4. Forgot Password")
    print("5. Admin View")
    print("6. Exit")

    choice = input("Enter Choice: ")

    if choice == "1":
        register()

    elif choice == "2":
        login()

    elif choice == "3":
        change_password()

    elif choice == "4":
        forgot_password()

    elif choice == "5":
        admin_view()

    elif choice == "6":
        print("Thank You!")
        break

    else:
        print("Invalid Choice!")

conn.close()
