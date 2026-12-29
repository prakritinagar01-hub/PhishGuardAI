from ml.features.url_features import extract_url_features
url = "http://192.168.1.1/login"

result = extract_url_features(url)

print("URL:", url)
print("Extracted Features:")

for feature, value in result.items():
    print(f"{feature}: {value}")
print("\nTesting invalid URL:")

try:
    extract_url_features("")
except ValueError as error:
    print("Validation working:", error)