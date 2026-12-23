import os

# Unit tests must never touch PostgreSQL or the on-disk key store.
os.environ["STORAGE_BACKEND"] = "memory"
os.environ["KEY_STORE_DIR"] = ""

