
import pandas as pd
import os
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, classification_report

# Load the email dataset
data = pd.read_csv("dataset/emails.csv")

# Separate email text and labels
X = data["email"]
y = data["label"]

# Split data into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.30, random_state=42, stratify=y
)

# Create the machine learning pipeline
model = Pipeline([
    ("tfidf", TfidfVectorizer()),
    ("classifier", LogisticRegression(max_iter=1000))
])

# Train the model
model.fit(X_train, y_train)

# Test the model
predictions = model.predict(X_test)

# Display evaluation results
accuracy = accuracy_score(y_test, predictions)

print("Email Threat Detection Model")
print("----------------------------")
print("Accuracy:", round(accuracy * 100, 2), "%")
print(classification_report(y_test, predictions))

# Save the trained model
os.makedirs("models", exist_ok=True)
joblib.dump(model, "models/email_model.pkl")

print("Model trained and saved successfully!")
