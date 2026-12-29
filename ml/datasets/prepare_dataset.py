
import pandas as pd
from pathlib import Path


def prepare_dataset(input_file: str, output_file: str):
    input_path = Path(input_file)
    output_path = Path(output_file)

    if not input_path.exists():
        raise FileNotFoundError(f"Dataset not found: {input_path}")

    df = pd.read_csv(input_path)

    required_columns = {"url", "label"}

    if not required_columns.issubset(df.columns):
        raise ValueError("Dataset must contain 'url' and 'label' columns.")

    df = df[["url", "label"]].dropna()
    df["url"] = df["url"].astype(str).str.strip()

    df = df[df["url"] != ""]
    df = df.drop_duplicates(subset=["url"])

    df["label"] = pd.to_numeric(df["label"], errors="raise").astype(int)

    if not set(df["label"].unique()).issubset({0, 1}):
        raise ValueError("Labels must be 0 (legitimate) or 1 (phishing).")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)

    print("Dataset preparation completed!")
    print(f"Total URLs: {len(df)}")
    print(f"Legitimate URLs: {(df['label'] == 0).sum()}")
    print(f"Phishing URLs: {(df['label'] == 1).sum()}")
    print(f"Saved to: {output_path}")


if __name__ == "__main__":
    prepare_dataset(
        input_file="ml/datasets/raw_urls.csv",
        output_file="ml/datasets/processed_urls.csv"
    )
