
from flask import Flask, render_template, request
import pandas as pd
import joblib
import ipaddress

from pathlib import Path
from urllib.parse import urlparse

from detector import extract_features, FEATURE_NAMES

app = Flask(__name__)

# Load trained Machine Learning model
BASE_DIR = Path(__file__).resolve().parent
model = joblib.load(BASE_DIR / "phishing_model.pkl")


def validate_url(url):

    if not url:
        raise ValueError("Please enter a website URL.")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Please enter a valid website URL.")

    return url, hostname.lower()


def is_reserved_example_domain(hostname):

    reserved_domains = {
        "example.com",
        "example.org",
        "example.net"
    }

    return (
        hostname in reserved_domains
        or any(
            hostname.endswith("." + domain)
            for domain in reserved_domains
        )
    )


@app.route("/", methods=["GET", "POST"])
def home():

    result = None

    if request.method == "POST":

        url = request.form.get("url", "").strip()

        try:
            # Step 1: Validate URL
            url, hostname = validate_url(url)

            # Step 2: Recognize reserved test domains
            if is_reserved_example_domain(hostname):

                result = (
                    "This is a reserved example domain. "
                    "It is not classified as phishing by this application."
                )

            else:
                # Step 3: Extract URL features
                features = extract_features(url)

                # Step 4: Convert features into DataFrame
                input_data = pd.DataFrame(
                    [features],
                    columns=FEATURE_NAMES
                )

                # Step 5: Predict using ML model
                prediction = model.predict(input_data)[0]

                # Step 6: Display result
                if prediction == 0:

                    result = (
                        "WARNING! This website may be a PHISHING website. "
                        "Avoid entering personal information."
                    )

                elif prediction == 1:

                    result = (
                        "This website is predicted to be LEGITIMATE. "
                        "However, always verify the website before using it."
                    )

                else:
                    result = "Unable to classify this website."

        except Exception as error:

            result = "Unable to analyse URL: " + str(error)

    return render_template("index.html", result=result)


if __name__ == "__main__":

    app.run(debug=True)
