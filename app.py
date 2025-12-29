from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from datetime import datetime
import sqlite3
import json
import xml.etree.ElementTree as ET
import os
import hashlib
from functools import wraps

app = Flask(__name__)
app.secret_key = 'secret-key'

# Конфигурация
ADMIN_PASSWORD = 'admin123'  # Пароль для административных страниц
DB_NAME = 'messenger.db'
LOG_DIR = 'logs'

# Создание директории для логов
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

# Инициализация базы данных
def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    
    # Таблица пользователей
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT UNIQUE NOT NULL,
                  email TEXT UNIQUE NOT NULL,
                  password TEXT NOT NULL,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    # Таблица сообщений
    c.execute('''CREATE TABLE IF NOT EXISTS messages
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  sender_id INTEGER NOT NULL,
                  receiver_id INTEGER NOT NULL,
                  message TEXT NOT NULL,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  FOREIGN KEY (sender_id) REFERENCES users (id),
                  FOREIGN KEY (receiver_id) REFERENCES users (id))''')
    
    conn.commit()
    conn.close()

# Функция логирования действий
def log_action(action, user_id=None, username=None, details=None):
    timestamp = datetime.now()
    log_entry = {
        'date': timestamp.strftime('%Y-%m-%d'),
        'time': timestamp.strftime('%H:%M:%S'),
        'action': action,
        'user_id': user_id,
        'username': username,
        'details': details
    }
    
    # Логирование в текстовый файл
    with open(f'{LOG_DIR}/actions.txt', 'a', encoding='utf-8') as f:
        f.write(f"[{log_entry['date']} {log_entry['time']}] {action}")
        if username:
            f.write(f" | User: {username}")
        if details:
            f.write(f" | Details: {details}")
        f.write('\n')
    
    # Логирование в JSON
    json_file = f'{LOG_DIR}/actions.json'
    logs = []
    if os.path.exists(json_file):
        with open(json_file, 'r', encoding='utf-8') as f:
            try:
                logs = json.load(f)
            except:
                logs = []
    logs.append(log_entry)
    with open(json_file, 'w', encoding='utf-8') as f:
        json.dump(logs, f, ensure_ascii=False, indent=2)
    
    # Логирование в XML
    xml_file = f'{LOG_DIR}/actions.xml'
    if os.path.exists(xml_file):
        tree = ET.parse(xml_file)
        root = tree.getroot()
    else:
        root = ET.Element('actions')
        tree = ET.ElementTree(root)
    
    action_elem = ET.SubElement(root, 'action')
    ET.SubElement(action_elem, 'date').text = log_entry['date']
    ET.SubElement(action_elem, 'time').text = log_entry['time']
    ET.SubElement(action_elem, 'action_type').text = action
    if user_id:
        ET.SubElement(action_elem, 'user_id').text = str(user_id)
    if username:
        ET.SubElement(action_elem, 'username').text = username
    if details:
        ET.SubElement(action_elem, 'details').text = str(details)
    
    tree.write(xml_file, encoding='utf-8', xml_declaration=True)

# Декоратор для защиты административных страниц
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function

# Хеширование пароля (простое)
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

# Главная страница
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('inbox'))
    return redirect(url_for('register'))

# ========== ПУНКТ 1: Страница регистрации ==========
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        # ТОЧКА ОСТАНОВА 1: Проверьте значения из формы
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        
        # ТОЧКА ОСТАНОВА 2: Проверьте валидацию данных
        if not username or not email or not password:
            return render_template('register.html', error='Все поля обязательны для заполнения')
        
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        
        try:
            # ТОЧКА ОСТАНОВА 3: Проверьте хеширование пароля
            hashed_password = hash_password(password)
            # ТОЧКА ОСТАНОВА 4: Отследите выполнение SQL запроса
            c.execute('INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                     (username, email, hashed_password))
            user_id = c.lastrowid
            conn.commit()
            
            # ТОЧКА ОСТАНОВА 5: Проверьте созданный user_id
            log_action('REGISTRATION', user_id=user_id, username=username, details=f'Email: {email}')
            
            session['user_id'] = user_id
            session['username'] = username
            conn.close()
            return redirect(url_for('inbox'))
        except sqlite3.IntegrityError:
            conn.close()
            return render_template('register.html', error='Пользователь с таким именем или email уже существует')
    
    return render_template('register.html')

# Страница входа
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        # ТОЧКА ОСТАНОВА 1: Проверьте введенные данные
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        # ТОЧКА ОСТАНОВА 2: Проверьте хеширование пароля
        hashed_password = hash_password(password)
        # ТОЧКА ОСТАНОВА 3: Отследите выполнение SQL запроса
        c.execute('SELECT id, username FROM users WHERE username = ? AND password = ?',
                 (username, hashed_password))
        user = c.fetchone()
        conn.close()
        
        # ТОЧКА ОСТАНОВА 4: Проверьте результат запроса
        if user:
            session['user_id'] = user[0]
            session['username'] = user[1]
            log_action('LOGIN', user_id=user[0], username=user[1])
            return redirect(url_for('inbox'))
        else:
            return render_template('login.html', error='Неверное имя пользователя или пароль')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    if 'user_id' in session:
        log_action('LOGOUT', user_id=session.get('user_id'), username=session.get('username'))
    session.clear()
    return redirect(url_for('register'))

# ========== ПУНКТ 2: Страница отправки сообщения ==========
@app.route('/send', methods=['GET', 'POST'])
def send_message():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        # ТОЧКА ОСТАНОВА 1: Проверьте данные формы
        receiver_username = request.form.get('receiver')
        message_text = request.form.get('message')
        
        # ТОЧКА ОСТАНОВА 2: Проверьте валидацию
        if not receiver_username or not message_text:
            return render_template('send.html', error='Заполните все поля')
        
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        
        # ТОЧКА ОСТАНОВА 3: Отследите поиск получателя
        # Найти получателя
        c.execute('SELECT id FROM users WHERE username = ?', (receiver_username,))
        receiver = c.fetchone()
        
        # ТОЧКА ОСТАНОВА 4: Проверьте результат поиска
        if not receiver:
            conn.close()
            return render_template('send.html', error='Пользователь не найден')
        
        # ТОЧКА ОСТАНОВА 5: Проверьте значения перед вставкой
        # Отправить сообщение
        c.execute('INSERT INTO messages (sender_id, receiver_id, message) VALUES (?, ?, ?)',
                 (session['user_id'], receiver[0], message_text))
        conn.commit()
        conn.close()
        
        log_action('SEND_MESSAGE', user_id=session['user_id'], username=session['username'],
                  details=f'To: {receiver_username}')
        
        return render_template('send.html', success='Сообщение отправлено!')
    
    return render_template('send.html')

# ========== ПУНКТ 3: Страница просмотра входящих сообщений ==========
@app.route('/inbox')
def inbox():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('''SELECT m.id, m.message, m.created_at, u.username 
                 FROM messages m 
                 JOIN users u ON m.sender_id = u.id 
                 WHERE m.receiver_id = ? 
                 ORDER BY m.created_at DESC''',
             (session['user_id'],))
    messages = c.fetchall()
    conn.close()
    
    log_action('VIEW_INBOX', user_id=session['user_id'], username=session['username'])
    
    return render_template('inbox.html', messages=messages)

# ========== ПУНКТ 4: Административная страница просмотра пользователей ==========
@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        password = request.form.get('password')
        if password == ADMIN_PASSWORD:
            session['admin_logged_in'] = True
            log_action('ADMIN_LOGIN', details='Administrator logged in')
            return redirect(url_for('admin_users'))
        else:
            return render_template('admin_login.html', error='Неверный пароль')
    
    return render_template('admin_login.html')

@app.route('/admin/logout')
def admin_logout():
    log_action('ADMIN_LOGOUT', details='Administrator logged out')
    session.pop('admin_logged_in', None)
    return redirect(url_for('admin_login'))

@app.route('/admin/users')
@admin_required
def admin_users():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('SELECT id, username, email, created_at FROM users ORDER BY created_at DESC')
    users = c.fetchall()
    conn.close()
    
    log_action('ADMIN_VIEW_USERS', details='Administrator viewed users list')
    
    return render_template('admin_users.html', users=users)

# ========== ПУНКТ 5: Административная страница просмотра сообщений ==========
@app.route('/admin/messages')
@admin_required
def admin_messages():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('''SELECT m.id, s.username as sender, r.username as receiver, 
                 m.message, m.created_at 
                 FROM messages m 
                 JOIN users s ON m.sender_id = s.id 
                 JOIN users r ON m.receiver_id = r.id 
                 ORDER BY m.created_at DESC''')
    messages = c.fetchall()
    conn.close()
    
    log_action('ADMIN_VIEW_MESSAGES', details='Administrator viewed messages list')
    
    return render_template('admin_messages.html', messages=messages)

# ========== ПУНКТ 6: Административная страница просмотра логов ==========
@app.route('/admin/logs')
@admin_required
def admin_logs():
    logs = []
    
    # Чтение из JSON файла
    json_file = f'{LOG_DIR}/actions.json'
    if os.path.exists(json_file):
        with open(json_file, 'r', encoding='utf-8') as f:
            try:
                logs = json.load(f)
            except:
                logs = []
    
    # Сортировка по дате и времени (новые сначала)
    logs.sort(key=lambda x: f"{x.get('date', '')} {x.get('time', '')}", reverse=True)
    
    log_action('ADMIN_VIEW_LOGS', details='Administrator viewed logs')
    
    return render_template('admin_logs.html', logs=logs)

if __name__ == '__main__':
    init_db()
    # use_reloader=False отключает автоматический перезапуск, что исправляет проблему с путями в PyCharm
    app.run(debug=True, port=5000, use_reloader=False)

