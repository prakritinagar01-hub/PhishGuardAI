import pandas as pd
from pathlib import Path

# Dataset paths
DATA_DIR = Path(__file__).parent

INPUT_FILE = DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
OUTPUT_FILE = DATA_DIR / "phishguard_urls.csv"

print("Loading original dataset...")

df = pd.read_csv(
    INPUT_FILE,
    usecols=["URL", "label"]
)

original_count = len(df)

# Remove missing values
df = df.dropna(subset=["URL", "label"])

# Clean URL strings
df["URL"] = df["URL"].astype(str).str.strip()

# Remove empty URLs
df = df[df["URL"] != ""]

# Remove duplicate URLs
df = df.drop_duplicates(subset=["URL"])

# Convert labels:
# Original 0 = Phishing -> Project 1
# Original 1 = Legitimate -> Project 0
df["label"] = df["label"].map({
    0: 1,
    1: 0
})

# Keep only valid labels
df = df.dropna(subset=["label"])

df["label"] = df["label"].astype(int)

# Save cleaned dataset
df.to_csv(OUTPUT_FILE, index=False)

print("\nDataset preparation complete!")
print("Original records:", original_count)
print("Clean records:", len(df))
print("\nProject label counts:")
print(df["label"].value_counts().rename({
    1: "Phishing",
    0: "Legitimate"
}))

print("\nSaved to:", OUTPUT_FILE)