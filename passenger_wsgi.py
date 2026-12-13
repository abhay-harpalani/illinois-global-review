import os
import sys

# app.py opens its files relative to the current directory
app_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'app')
os.chdir(app_dir)
sys.path.insert(0, app_dir)

from app import app as application
