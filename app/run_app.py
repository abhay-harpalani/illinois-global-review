import os

# app.py opens its files relative to the current directory
os.chdir(os.path.dirname(os.path.abspath(__file__)))

from app import app

app.run(host='0.0.0.0', port=8081, debug=False)
