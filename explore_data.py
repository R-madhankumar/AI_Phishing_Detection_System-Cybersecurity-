import pandas as pd

# Load the dataset
df = pd.read_csv('dataset.csv')

# See how many rows and columns
print("Shape of dataset:")
print(df.shape)
print()

# See first 5 rows
print("First 5 rows:")
print(df.head())
print()

# See all column names
print("Column names:")
print(df.columns.tolist())
print()

# See how many phishing vs safe
print("Phishing vs Safe count:")
print(df['status'].value_counts())