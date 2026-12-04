from app.core.database import Base, engine
from app import models

Base.metadata.create_all(bind=engine)

print("Database tables created successfully.")
print("Tables:", sorted(Base.metadata.tables.keys()))
