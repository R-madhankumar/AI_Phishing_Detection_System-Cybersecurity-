import requests
import json

url = "http://paypal-verify-login.suspicious-site.com/secure/update"

response = requests.post(
    "http://localhost:5000/predict",
    json={"url": url}
)

result = response.json()
print(json.dumps(result, indent=2))