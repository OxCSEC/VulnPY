import sqlite3
from flask import Flask, request, render_template_string, session, redirect, url_for

app = Flask(__name__)
app.secret_key = "insecure_key_for_demo_only"

# Database initialization
def init_db():
    db = sqlite3.connect("database.db")
    db.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, bio TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY, user_id INTEGER, content TEXT)")
    
    # Add some dummy data if empty
    cursor = db.cursor()
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        db.execute("INSERT INTO users (username, password, bio) VALUES ('admin', 'password123', 'I am the admin.')")
        db.execute("INSERT INTO users (username, password, bio) VALUES ('alice', 'secret', 'Hello, I am Alice.')")
        db.execute("INSERT INTO messages (user_id, content) VALUES (1, 'Admin message')")
    db.commit()
    db.close()

init_db()

def get_db_connection():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn

# 1. SQL Injection Vulnerability
# VULNERABLE: Directly concatenating user input into a SQL query.
# SECURE: Use parameterized queries: conn.execute("... WHERE username=?", (username,))
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        
        conn = get_db_connection()
        # DANGEROUS: String formatting in SQL
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        user = conn.execute(query).fetchone()
        
        if user:
            session["user_id"] = user["id"]
            return redirect(url_for("profile", user_id=user["id"]))
        return "Login Failed"
    
    return '''
        <form method="post">
            Username: <input name="username"><br>
            Password: <input name="password" type="password"><br>
            <input type="submit" value="Login">
        </form>
    '''

# 2. XSS (Cross-Site Scripting) Vulnerability
# VULNERABLE: Rendering user input directly into HTML without escaping.
# SECURE: Use Flask/Jinja2's default auto-escaping or |e filter.
@app.route("/profile/<int:user_id>")
def profile(user_id):
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return "User not found", 404
        
    # DANGEROUS: User-provided 'bio' is rendered directly into the template string
    template = f"<h1>Profile of {user['username']}</h1><p>Bio: {user['bio']}</p>"
    template += '<br><a href="/update_bio">Update Bio</a>'
    return render_template_string(template)

# 3. IDOR (Insecure Direct Object Reference) Vulnerability
# VULNERABLE: Allowing any user to access/modify any record by ID without checking ownership.
# SECURE: Always verify that the logged-in user owns the resource being accessed.
@app.route("/api/user/<int:user_id>")
def get_user_data(user_id):
    # DANGEROUS: No check if session["user_id"] matches the requested user_id
    conn = get_db_connection()
    user = conn.execute("SELECT username, bio FROM users WHERE id = ?", (user_id,)).fetchone()
    if user:
        return {"username": user["username"], "bio": user["bio"]}
    return {"error": "Not found"}, 404

# 4. CSRF (Cross-Site Request Forgery) Vulnerability
# VULNERABLE: State-changing action (POST) without a unique, unpredictable token.
# SECURE: Use Flask-WTF or a custom CSRF token validation.
@app.route("/update_bio", methods=["GET", "POST"])
def update_bio():
    if "user_id" not in session:
        return redirect(url_for("login"))
        
    if request.method == "POST":
        new_bio = request.form.get("bio")
        user_id = session["user_id"]
        
        conn = get_db_connection()
        conn.execute("UPDATE users SET bio = ? WHERE id = ?", (new_bio, user_id))
        conn.commit()
        return "Bio updated! <a href='/profile/" + str(user_id) + "'>Back</a>"

    return '''
        <form method="post">
            New Bio: <input name="bio">
            <input type="submit" value="Update">
        </form>
    '''

@app.route("/")
def index():
    return '<h1>Vulnerable App</h1><a href="/login">Login</a>'

if __name__ == "__main__":
    app.run(debug=True, port=5000)
