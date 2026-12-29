
from backend.database.database import engine, Base
from backend.database import models

Base.metadata.create_all(bind=engine)

print("PhishGuard AI database tables created successfully!")

for table_name in Base.metadata.tables:
    print(f"Created table: {table_name}")
