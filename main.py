from flask import Flask, render_template, request, jsonify, session, redirect
import sqlite3
import re
import datetime

app = Flask(__name__)
app.secret_key = 'halum_halum_halum'

def extract_id():
    if 'username' in session:
        db_path = sqlite3.connect('databases/userdata.db')
        cur = db_path.cursor()
        cur.execute("SELECT UserID FROM udata WHERE username = ?", (session['username'],))
        user_id = cur.fetchone()[0]
        db_path.close()
        return user_id
    return None

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method == 'POST':
        return handle_login()
    return render_template('login.html')
def handle_login():
    uname = request.form.get('user')
    passwd = request.form.get('pass')
    db_path = sqlite3.connect('databases/userdata.db')
    cur = db_path.cursor()
    cur.execute("SELECT * FROM udata WHERE (username = ? OR email = ?) AND password = ?",(uname, uname, passwd))
    if cur.fetchone():
        uname = cur.execute("select username from udata where username = ? or email = ?",(uname,uname)).fetchone()[0]
        session['username'] = uname
        db_path.close()
        return jsonify({"success": True})
    else:
        db_path.close()
        return jsonify({"success": False})

@app.route('/signup',methods=['GET'])
def signup():
    return render_template('signup.html')

@app.route('/register',methods=['POST'])
def register():
    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip()
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    
    # Validation
    if not all([name, email, username, password]):
        return jsonify({"success": False, "message": "All fields are required."})
    if len(username) < 3:
        return jsonify({"success": False, "message": "Username must be at least 3 characters long."})
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return jsonify({"success": False, "message": "Username can only contain letters, numbers, and underscores."})
    if len(password) < 6:
        return jsonify({"success": False, "message": "Password must be at least 6 characters long."})
    if not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
        return jsonify({"success": False, "message": "Please enter a valid email address."})
    
    db_path = sqlite3.connect('databases/userdata.db')
    cur = db_path.cursor()
    
    try:
        # Check if username already exists
        cur.execute("SELECT * FROM udata WHERE username = ?", (username,))
        if cur.fetchone():
            db_path.close()
            return jsonify({"success": False, "message": "Username already exists. Please choose another."})
        
        # Check if email already exists
        cur.execute("SELECT * FROM udata WHERE email = ?", (email,))
        if cur.fetchone():
            db_path.close()
            return jsonify({"success": False, "message": "Email already registered. Please use a different email."})
        
        # Insert new user
        cur.execute("INSERT INTO udata (UserID,name, email, username, password) VALUES (NULL,?, ?, ?, ?)", (name, email, username, password))
        db_path.commit()
        db_path.close()
        return jsonify({"success": True, "message": "Registration successful! Redirecting to login..."})
    except Exception as e:
        db_path.close()
        return jsonify({"success": False, "message": f"Registration failed. Please try again. Error: {str(e)}"})

@app.route('/dashboard',methods=['GET','POST'])
def dashboard():
    if 'username' not in session:
        return redirect('/login')
    return render_template('dashboard.html')

@app.route('/password-manage',methods=['POST','GET','DELETE','PUT'])
def save_password():
    if(request.method == 'POST'):
        site = request.form.get('site')
        username = request.form.get('username')
        password = request.form.get('password')
        if not all([site, username,password]):
            return jsonify({"success": False, "message" : "All fields are required."})
        user_id = extract_id()
        db_path = sqlite3.connect('databases/credentials.db')
        cur = db_path.cursor()
        try:
            cur.execute("INSERT INTO password_table (UserID, Platform, Username, Password) VALUES (?, ?, ?, ?)", (user_id, site, username, password))
            db_path.commit()
            db_path.close()
            return jsonify({"success": True, "message": "Credentials saved successfully!"})
        except Exception as e:
            db_path.close()
            return jsonify({"success": False, "message": f"Failed to save credentials. Please try again. Error: {str(e)}"})
    elif(request.method == 'GET'):
        return get_credentials()
    elif(request.method == 'DELETE'):
        return delete_password()
    else:
        return update_credential()

def get_credentials():
    if 'username' not in session:
        return jsonify({"success": False, "message": "Unauthorized"})
    user_id = extract_id()
    db_path = sqlite3.connect('databases/credentials.db')
    cur = db_path.cursor()
    try:
        cur.execute("SELECT ID, Platform, Username, Password FROM password_table WHERE UserID = ?", (user_id,))
        credentials = cur.fetchall()
        db_path.close()
        creds_list = [{"id": cred[0], "platform": cred[1], "username": cred[2], "password": cred[3]} for cred in credentials]
        return jsonify({"success": True, "credentials": creds_list})
    except Exception as e:
        db_path.close()
        return jsonify({"success": False, "message": f"Failed to retrieve credentials. Please try again. Error: {str(e)}"})

def update_credential():
    if 'username' not in session:
        return jsonify({"success": False, "message": "Unauthorized"})
    pass_id = request.form.get('password_id')
    platform = request.form.get('site')
    username = request.form.get('username')
    password = request.form.get('password')
    if not all([pass_id,platform,username,password]):
        return jsonify({"success":False,"message":"All required."})
    db = sqlite3.connect('databases/credentials.db')
    cur = db.cursor()
    try:
        cur.execute("update password_table set Platform = ?,Username = ?,Password = ? where ID = ?",(platform,username,password,pass_id))
        db.commit()
        db.close()
        return jsonify({"success": True,"message":"Updated successfully!"})
    except Exception as e:
        db.close()
        return jsonify({"success": False, "message": f"Failed to update. {str(e)}"})

def delete_password():
    if 'username' not in session:
        return jsonify({"success": False, "message": "Unauthorized"})
    password_id = request.form.get('password_id')
    if not password_id:
        return jsonify({"success": False, "message": "Password ID is required."})
    
    user_id = extract_id()
    db_path = sqlite3.connect('databases/credentials.db')
    cur = db_path.cursor()
    try:
        cur.execute("DELETE FROM password_table WHERE ID = ? AND UserID = ?", (password_id, user_id))
        db_path.commit()
        db_path.close()
        return jsonify({"success": True, "message": "Password deleted successfully!"})
    except Exception as e: 
        db_path.close()
        return jsonify({"success": False, "message": f"Failed to delete password. Error: {str(e)}"})

@app.route('/passkey-verify',methods=['POST'])
def verify_passkey():
    if 'username' not in session:
        return jsonify({"valid": False, "message": "Unauthorized"})
    user_id = extract_id()
    db1 = sqlite3.connect('databases/userdata.db')
    db2 = sqlite3.connect('databases/credentials.db')
    cur1 = db1.cursor()
    cur2 = db2.cursor()
    ver_pass = cur1.execute("SELECT PassKey FROM udata where UserID = ?",(user_id,)).fetchone()[0]
    try:
        pass_key = request.form.get('pass_key')
        if(pass_key != ver_pass):
            db1.close()
            db2.close()
            return jsonify({"valid": False, "message": "Incorrect Passkey."})
        else:
            return jsonify({"valid": True})
    except Exception as e:
        return jsonify({"valid": False, "message": "Some error occurred."})


@app.route('/notes',methods=['POST','GET','DELETE','PUT'])
def submit_note():
    if(request.method == 'POST'):
        date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        title = request.form.get('title')
        note = request.form.get('content')
        if not all([title,note]):
            return jsonify({"success": False, "message" : "Error occurred, Please try again later."})
        user_id = extract_id()
        db_path = sqlite3.connect('databases/credentials.db')
        cur = db_path.cursor()
        try:
            cur.execute("INSERT INTO notes_table (UserID,Topic,Note,Date) VALUES (?,?,?,?)",(user_id,title,note,date))
            db_path.commit()
            db_path.close()
            return jsonify({"success": True, "message" : "Note saved successfully!"})
        except Exception as e:
            db_path.close()
            return jsonify({"success" : False, "message" : f"Failed to save note. Please try again. Error: {str(e)}"})
    elif(request.method == 'GET'):
        return get_notes()
    elif(request.method == 'PUT'):
        return update_note()
    else:
        return delete_note()

def update_note():
    date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    note_id = request.form.get('note_id')
    title = request.form.get('title')
    note = request.form.get('content')
    if not all([note_id,title,note]):
        return jsonify({"success": False,"message": "Error occurred."})
    db = sqlite3.connect('databases/credentials.db')
    cur = db.cursor()
    try:
        cur.execute("update notes_table set Topic = ?,Note = ?,Date = ? where ID = ?",(title,note,date,note_id))
        db.commit()
        db.close()
        return jsonify({"success": True,"message":"Note updated successfully!"})
    except Exception as e:
        db.close()
        return jsonify({"success": False, "message": "Failed to update note."})

def get_notes():
    if 'username' not in session:
        return jsonify({"success":False,"message":"Unauthorized"})
    user_id = extract_id()
    db_path = sqlite3.connect('databases/credentials.db')
    cur = db_path.cursor()
    try:
        cur.execute("SELECT ID,Topic,Note,Date from notes_table where UserID = ?",(user_id,))
        notes = cur.fetchall()
        db_path.close()
        notes_list = [{"id": note[0],"topic": note[1],"content" : note[2],"date" : note[3]} for note in notes]
        return jsonify({"success":True,"notes":notes_list})
    except Exception as e:
        db_path.close()
        return jsonify({"success":False,"message":f"Failed to retrive notes. {str(e)}"})

def delete_note():
    if 'username' not in session:
        return jsonify({"success":False,"message":"Unauthorized"})
    note_id = request.form.get('note_id')
    if not note_id:
        return jsonify({"success": False, "message": "Note ID is required."})
    user_id = extract_id()
    db_path = sqlite3.connect('databases/credentials.db')
    cur = db_path.cursor()
    try:
        cur.execute("delete from notes_table where ID = ? and UserID = ?",(note_id,user_id))
        db_path.commit()
        db_path.close()
        return jsonify({"success": True,"message": "Deleted successfully!"})
    except Exception as e:
        db_path.close()
        return jsonify({"success": False, "message": f"Failed to delete. {str(e)}"})

@app.route('/get-user-data', methods=['GET'])
def get_user_data():
    if 'username' not in session:
        return jsonify({"success": False, "message": "Unauthorized"})
    
    user_id = extract_id()
    db_path = sqlite3.connect('databases/userdata.db')
    cur = db_path.cursor()
    try:
        cur.execute("SELECT name, username, email, PassKey FROM udata WHERE UserID = ?", (user_id,))
        result = cur.fetchone()
        db_path.close()
        if result:
            name, username, email, passkey = result
            has_passkey = passkey and passkey != '0000'  # Has passkey if not NULL and not default
            return jsonify({
                "success": True, 
                "name": name, 
                "username": username, 
                "email": email,
                "has_passkey": has_passkey
            })
        else:
            return jsonify({"success": False, "message": "User not found"})
    except Exception as e:
        db_path.close()
        return jsonify({"success": False, "message": f"Error retrieving user data. {str(e)}"})

@app.route('/settings', methods=['GET','POST','PUT','DELETE'])
def settings():
    if 'username' not in session:
        return jsonify({"success": False,"message":"Unauthorized"})
    if request.method == 'GET':
        return render_template('settings.html')
    elif request.method == 'POST' and request.form.get('type') == 'password_edit':
        return change_password()
    elif request.method == 'POST' and request.form.get('type') == 'profile_update':
        return update_profile()
    elif request.method == 'POST' and request.form.get('type') == 'set_passkey':
        return set_passkey()
    elif request.method == 'POST' and request.form.get('type') == 'all_pass_del':
        return delete_all_passwords()
    elif request.method == 'POST' and request.form.get('type') == 'all_notes_del':
        return delete_all_notes()
    elif request.method == 'POST' and request.form.get('type') == 'account_del':
        return delete_account()
    
def change_password():
    user_id = extract_id()
    curr_pass = request.form.get('current_password');
    new_pass = request.form.get('new_password');
    if not all([curr_pass,new_pass]):
        return jsonify({"success": False,"message": "All fields are required."})
    db = sqlite3.connect('databases/userdata.db')
    cur = db.cursor()
    try:
        cur.execute("update udata set password = ? where UserID = ? and password = ?",(new_pass,user_id,curr_pass))
        db.commit()
        db.close()
        return jsonify({"success": True,"message": "Password changed successfully!"})
    except Exception as e:
        db.close()
        return jsonify({"success": False,"message": f"Error occurred. {str(e)}"})
def update_profile():
    user_id = extract_id()
    name = request.form.get('name')
    username = request.form.get('username')
    email = request.form.get('email')
    if not all([name,username,email]):
        return jsonify({"success": False,"message" : "All fields required."})
    db = sqlite3.connect('databases/userdata.db')
    cur = db.cursor()
    try:
        cur.execute("update udata set name = ?, username = ?, email = ? where UserID = ?",(name,username,email,user_id))
        db.commit()
        db.close()
        session['username'] = username
        return jsonify({"success": True,"message" : "Profile updated successfully!"})
    except Exception as e:
        db.close()
        return jsonify({"success": False,"message" : f"Error occurred. {str(e)}"})
def set_passkey():
    user_id = extract_id()
    old_pass_key = request.form.get('old_pass_key')
    new_pass_key = request.form.get('new_pass_key')
    if not all([old_pass_key, new_pass_key]):
        return jsonify({"success": False, "message": "All fields are required."})
    db = sqlite3.connect('databases/userdata.db')
    cur = db.cursor()
    try:
        cur.execute("select PassKey from udata where UserID = ?", (user_id,))
        result = cur.fetchone()
        if not result or result[0] != old_pass_key:
            db.close()
            return jsonify({"success": False, "message": "Current passkey verification failed. Try again."})
        cur.execute("UPDATE udata SET PassKey = ? WHERE UserID = ?", (new_pass_key, user_id))
        db.commit()
        db.close()
        return jsonify({"success": True, "message": "Passkey updated successfully!"})
    except Exception as e:
        db.close()
        return jsonify({"success": False,"message": f"Error occurred. {str(e)}"})
def delete_all_passwords():
    user_id = extract_id()
    db = sqlite3.connect('databases/credentials.db')
    cur = db.cursor()
    try:
        cur.execute("delete from password_table where UserID = ?", (user_id,))
        db.commit()
        db.close()
        return jsonify({"success": True,"message" : "All passwords are deleted."})
    except Exception as e:
        db.close()
        return jsonify({"success": False,"message": f"Error occurred. {str(e)}"})
def delete_all_notes():
    user_id = extract_id()
    db = sqlite3.connect('databases/credentials.db')
    cur = db.cursor()
    try:
        cur.execute("delete from notes_table where UserID = ?", (user_id,))
        db.commit()
        db.close()
        return jsonify({"success": True,"message" : "All notes are deleted."})
    except Exception as e:
        db.close()
        return jsonify({"success": False,"message": f"Error occurred (this function). {str(e)}"})
def delete_account():
    user_id = extract_id()
    delete_all_passwords()
    delete_all_notes()
    db = sqlite3.connect('databases/userdata.db')
    cur = db.cursor()
    try:
        cur.execute("delete from udata where UserID = ?", (user_id,))
        db.commit()
        db.close()
        return jsonify({"success": True, "message": "Account deleted successfully!"})
    except Exception as e:
        db.close()
        return jsonify({"success": False, "message": f"Error occurred. {str(e)}"})

@app.route('/logout', methods=['POST','GET'])
def logout():
    session.clear()
    return jsonify({"success" : True})

if __name__ == '__main__':
    app.run(debug=True)
