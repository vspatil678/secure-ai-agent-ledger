import os

# Unit tests must not use external storage, keys, or the configured anchor.
os.environ["STORAGE_BACKEND"] = "memory"
os.environ["KEY_STORE_DIR"] = ""
os.environ["ANCHOR_BACKEND"] = "none"

