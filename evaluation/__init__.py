import os

# The harness must never touch the real database, key store or chain.
os.environ["STORAGE_BACKEND"] = "memory"
os.environ["KEY_STORE_DIR"] = ""
os.environ["ANCHOR_BACKEND"] = "none"