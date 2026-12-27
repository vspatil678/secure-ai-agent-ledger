import os

os.environ["CORS_ALLOW_ORIGINS"] = "http://localhost:4200"
# unit tests never need a chain
os.environ["ANCHOR_BACKEND"] = "none"
# Unit tests must never touch PostgreSQL or the on-disk key store.
os.environ["STORAGE_BACKEND"] = "memory"
os.environ["KEY_STORE_DIR"] = ""