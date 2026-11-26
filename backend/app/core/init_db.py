
from app.core.database import Base, engine
from app.models import User, FileAnalysis


def initialize_database():
    Base.metadata.create_all(bind=engine)


if __name__ == "__main__":
    initialize_database()
    print("ThreatLens AI database initialized successfully.")
