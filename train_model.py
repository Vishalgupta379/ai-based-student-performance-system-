"""Wrapper preserving 'python3 models/train_model.py' compatibility."""

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from train_model import train_and_select_model

if __name__ == "__main__":
    train_and_select_model()
