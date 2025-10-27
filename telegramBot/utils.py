import sys
import os

# Add path to access app/feature.py
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app')))

from feature import FeatureExtraction

def extract_features_from_url(url):
    extractor = FeatureExtraction(url)
    return extractor.getFeaturesList()
