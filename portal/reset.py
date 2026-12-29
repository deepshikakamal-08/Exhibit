"""python -m portal.reset : put back clean logs (no attack) and clean marks. Safe while the portal is running."""
from .seed import build

if __name__ == "__main__":
    for name, count in build().items():
        print(f"{name}: {count} lines")
    print("Clean logs and marks restored.")
