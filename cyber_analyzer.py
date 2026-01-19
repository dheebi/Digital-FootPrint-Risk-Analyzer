# ========================================
# DIGITAL FOOTPRINT RISK ANALYZER
# Context-Aware Cyber Security System
# ========================================

import streamlit as st

# THIS MUST BE THE FIRST STREAMLIT COMMAND!
st.set_page_config(page_title="Cyber Footprint Analyzer", layout="wide", page_icon="🛡️")

import re
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize
from nltk.sentiment import SentimentIntensityAnalyzer
from nltk.stem import WordNetLemmatizer
import pandas as pd
import plotly.graph_objects as go
from collections import Counter

# Download required NLTK data (run once)
def download_nltk_data():
    """Download all required NLTK data"""
    required_packages = [
        ('tokenizers/punkt', 'punkt'),
        ('tokenizers/punkt_tab', 'punkt_tab'),
        ('corpora/stopwords', 'stopwords'),
        ('sentiment/vader_lexicon', 'vader_lexicon'),
        ('corpora/wordnet', 'wordnet'),
        ('taggers/averaged_perceptron_tagger', 'averaged_perceptron_tagger'),
        ('corpora/omw-1.4', 'omw-1.4')
    ]
    
    for path, package in required_packages:
        try:
            nltk.data.find(path)
        except LookupError:
            try:
                nltk.download(package, quiet=True)
            except:
                pass

# Call download function
download_nltk_data()

# ========================================
# MODULE 1: TEXT PREPROCESSING
# ========================================
class TextPreprocessor:
    def __init__(self):
        self.lemmatizer = WordNetLemmatizer()
        try:
            self.stop_words = set(stopwords.words('english'))
        except:
            nltk.download('stopwords', quiet=True)
            self.stop_words = set(stopwords.words('english'))
    
    def preprocess(self, text):
        """Clean and preprocess text"""
        # Convert to lowercase
        text = text.lower()
        
        # Remove URLs
        text = re.sub(r'http\S+|www\S+|https\S+', '', text)
        
        # Remove special characters but keep basic punctuation
        text = re.sub(r'[^a-zA-Z0-9\s.,!?@]', '', text)
        
        # Tokenization
        try:
            tokens = word_tokenize(text)
        except Exception as e:
            # Fallback: simple split if NLTK fails
            tokens = text.split()
        
        # Remove stopwords and lemmatize
        processed_tokens = [
            self.lemmatizer.lemmatize(word) 
            for word in tokens 
            if word not in self.stop_words and len(word) > 2
        ]
        
        return ' '.join(processed_tokens), tokens

# ========================================
# MODULE 2: NLP CONTEXT ANALYZER
# ========================================
class ContextAnalyzer:
    def __init__(self):
        try:
            self.sia = SentimentIntensityAnalyzer()
        except:
            nltk.download('vader_lexicon', quiet=True)
            self.sia = SentimentIntensityAnalyzer()
        
        # Emotional vulnerability keywords
        self.vulnerability_keywords = {
            'lonely': 3, 'alone': 2, 'sad': 2, 'depressed': 3, 'anxious': 2,
            'stressed': 2, 'worried': 2, 'scared': 2, 'confused': 2, 'lost': 2,
            'desperate': 3, 'help': 1, 'please': 1, 'need': 1, 'struggling': 3
        }
        
        # Trust-seeking language patterns
        self.trust_patterns = [
            r'\bnew here\b', r'\bplease help\b', r'\bcan someone\b',
            r'\bneed advice\b', r'\btrust me\b', r'\bhonest\b',
            r'\bpromise\b', r'\bbelieve me\b'
        ]
        
        # Oversharing indicators
        self.oversharing_patterns = [
            r'\bjust got\b', r'\bmy new\b', r'\bi live\b',
            r'\bworking at\b', r'\bmy phone\b', r'\bmy email\b',
            r'\bevery day\b', r'\busually\b', r'\balways\b'
        ]
    
    def analyze_sentiment(self, text):
        """Analyze emotional tone"""
        scores = self.sia.polarity_scores(text)
        return scores
    
    def detect_vulnerability(self, text, tokens):
        """Detect emotional vulnerability indicators"""
        text_lower = text.lower()
        vulnerability_score = 0
        found_keywords = []
        
        for keyword, weight in self.vulnerability_keywords.items():
            if keyword in text_lower:
                vulnerability_score += weight
                found_keywords.append(keyword)
        
        return {
            'score': min(vulnerability_score, 10),  # Cap at 10
            'keywords': found_keywords
        }
    
    def detect_trust_seeking(self, text):
        """Detect trust-seeking language"""
        matches = []
        for pattern in self.trust_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                matches.append(pattern.replace(r'\b', '').replace('\\', ''))
        return matches
    
    def detect_oversharing(self, text):
        """Detect oversharing patterns"""
        matches = []
        for pattern in self.oversharing_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                matches.append(pattern.replace(r'\b', '').replace('\\', ''))
        return matches

# ========================================
# MODULE 3: SENSITIVE INFO DETECTOR
# ========================================
class SensitiveInfoDetector:
    def __init__(self):
        self.patterns = {
            'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'phone': r'\b\d{10}\b|\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b',
            'location': r'\b(city|street|avenue|road|district|state|country|live in|from|located)\b',
            'organization': r'\b(company|university|college|school|work at|working at|employed at)\b',
            'time_routine': r'\b(every day|daily|usually|always|morning|evening|night|weekend)\b',
            'personal_id': r'\b(ssn|passport|license|id number|account)\b'
        }
    
    def detect_all(self, text):
        """Detect all types of sensitive information"""
        results = {}
        
        for info_type, pattern in self.patterns.items():
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                results[info_type] = len(matches)
        
        return results

# ========================================
# MODULE 4: FEATURE EXTRACTION
# ========================================
class FeatureExtractor:
    def extract_features(self, text, context_analysis, sensitive_info):
        """Extract numerical features for risk scoring"""
        features = {}
        
        # Vulnerability features
        features['vulnerability_score'] = context_analysis['vulnerability']['score']
        features['negative_sentiment'] = abs(context_analysis['sentiment']['neg']) * 10
        
        # Trust-seeking features
        features['trust_seeking_count'] = len(context_analysis['trust_seeking'])
        
        # Oversharing features
        features['oversharing_count'] = len(context_analysis['oversharing'])
        
        # Sensitive info features
        features['sensitive_info_count'] = sum(sensitive_info.values())
        features['email_exposed'] = 1 if 'email' in sensitive_info else 0
        features['phone_exposed'] = 1 if 'phone' in sensitive_info else 0
        features['location_exposed'] = 1 if 'location' in sensitive_info else 0
        
        # Text characteristics
        features['text_length'] = len(text.split())
        features['unique_word_ratio'] = len(set(text.split())) / max(len(text.split()), 1)
        
        return features

# ========================================
# MODULE 5: ML RISK SCORING ENGINE
# ========================================
class RiskScoringEngine:
    def __init__(self):
        # Feature weights (tuned for cyber risk assessment)
        self.weights = {
            'vulnerability_score': 8.0,
            'negative_sentiment': 5.0,
            'trust_seeking_count': 6.0,
            'oversharing_count': 7.0,
            'sensitive_info_count': 9.0,
            'email_exposed': 10.0,
            'phone_exposed': 10.0,
            'location_exposed': 8.0
        }
    
    def calculate_risk_score(self, features):
        """Calculate weighted risk score (0-100)"""
        risk_score = 0
        
        for feature, value in features.items():
            if feature in self.weights:
                risk_score += value * self.weights[feature]
        
        # Normalize to 0-100 scale
        risk_score = min(risk_score, 100)
        
        return round(risk_score, 2)
    
    def classify_risk_level(self, risk_score):
        """Classify risk level"""
        if risk_score < 30:
            return "Low", "🟢"
        elif risk_score < 60:
            return "Medium", "🟡"
        else:
            return "High", "🔴"

# ========================================
# MODULE 6: EXPLAINABLE AI LAYER
# ========================================
class ExplainableAI:
    def generate_explanations(self, features, context_analysis, sensitive_info, text):
        """Generate human-readable explanations"""
        explanations = []
        recommendations = []
        
        # Vulnerability explanations
        if features['vulnerability_score'] > 3:
            explanations.append({
                'type': 'Emotional Vulnerability',
                'severity': 'High',
                'reason': f"Detected emotional keywords: {', '.join(context_analysis['vulnerability']['keywords'])}",
                'impact': 'Emotional language attracts social engineering attacks'
            })
            recommendations.append("Avoid sharing emotional states publicly")
        
        # Trust-seeking explanations
        if features['trust_seeking_count'] > 0:
            explanations.append({
                'type': 'Trust-Seeking Language',
                'severity': 'Medium',
                'reason': f"Found {features['trust_seeking_count']} trust-seeking phrases",
                'impact': 'Scammers target users who appear trusting or naive'
            })
            recommendations.append("Be cautious with phrases like 'please help' or 'new here'")
        
        # Sensitive info explanations
        if features['sensitive_info_count'] > 0:
            info_types = ', '.join(sensitive_info.keys())
            explanations.append({
                'type': 'Information Exposure',
                'severity': 'High',
                'reason': f"Exposed: {info_types}",
                'impact': 'Personal information enables targeted attacks'
            })
            recommendations.append(f"Remove or obscure {info_types} from public posts")
        
        # Oversharing explanations
        if features['oversharing_count'] > 2:
            explanations.append({
                'type': 'Oversharing Behavior',
                'severity': 'Medium',
                'reason': f"Frequent sharing of routines and habits detected",
                'impact': 'Predictable behavior makes you an easier target'
            })
            recommendations.append("Limit sharing daily routines and patterns")
        
        # General recommendations
        if not recommendations:
            recommendations.append("Maintain current privacy practices")
        
        recommendations.append("Enable two-factor authentication on all accounts")
        recommendations.append("Regularly review and update privacy settings")
        
        return explanations, recommendations
    
    def highlight_risky_text(self, text, context_analysis, sensitive_info):
        """Highlight risky portions of text"""
        highlighted = []
        
        # Highlight vulnerability keywords
        for keyword in context_analysis['vulnerability']['keywords']:
            if keyword in text.lower():
                highlighted.append(('vulnerability', keyword))
        
        # Highlight sensitive info patterns
        for info_type in sensitive_info.keys():
            highlighted.append(('sensitive', info_type))
        
        return highlighted

# ========================================
# MAIN APPLICATION
# ========================================
def main():
    # Custom CSS
    st.markdown("""
        <style>
        .main {background-color: #0e1117;}
        .stButton>button {
            background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
            color: white;
            border-radius: 10px;
            padding: 10px 24px;
            font-weight: bold;
        }
        </style>
    """, unsafe_allow_html=True)
    
    # Header
    st.markdown("<h1 style='text-align: center; color: #667eea;'>🛡️ Digital Footprint Risk Analyzer</h1>", unsafe_allow_html=True)
    st.markdown("<p style='text-align: center; color: #888;'>Context-Aware Cyber Security System with Explainable AI</p>", unsafe_allow_html=True)
    st.markdown("---")
    
    # Initialize modules
    preprocessor = TextPreprocessor()
    context_analyzer = ContextAnalyzer()
    sensitive_detector = SensitiveInfoDetector()
    feature_extractor = FeatureExtractor()
    risk_engine = RiskScoringEngine()
    explainer = ExplainableAI()
    
    # User Input
    col1, col2 = st.columns([2, 1])
    
    with col1:
        st.subheader("📝 Enter Your Digital Content")
        user_bio = st.text_area("Bio / About Me", placeholder="E.g., Software engineer from California...", height=100)
        user_posts = st.text_area("Social Media Posts", placeholder="E.g., Just moved to a new city! Looking for friends...", height=150)
        user_comments = st.text_area("Comments / Messages", placeholder="E.g., Can someone help me? I'm new here...", height=100)
    
    with col2:
        st.subheader("ℹ️ Additional Info")
        username = st.text_input("Username (optional)")
        email = st.text_input("Email (optional)")
        st.info("💡 All analysis is done locally. No data is stored.")
    
    # Analyze Button
    if st.button("🔍 Analyze Risk", use_container_width=True):
        # Combine all text
        combined_text = f"{user_bio} {user_posts} {user_comments} {username} {email}"
        
        if len(combined_text.strip()) < 10:
            st.error("Please enter more content for analysis (at least 10 characters)")
            return
        
        with st.spinner("🧠 Analyzing your digital footprint..."):
            try:
                # Module 1: Preprocessing
                processed_text, tokens = preprocessor.preprocess(combined_text)
                
                # Module 2: Context Analysis
                sentiment = context_analyzer.analyze_sentiment(combined_text)
                vulnerability = context_analyzer.detect_vulnerability(combined_text, tokens)
                trust_seeking = context_analyzer.detect_trust_seeking(combined_text)
                oversharing = context_analyzer.detect_oversharing(combined_text)
                
                context_analysis = {
                    'sentiment': sentiment,
                    'vulnerability': vulnerability,
                    'trust_seeking': trust_seeking,
                    'oversharing': oversharing
                }
                
                # Module 3: Sensitive Info Detection
                sensitive_info = sensitive_detector.detect_all(combined_text)
                
                # Module 4: Feature Extraction
                features = feature_extractor.extract_features(combined_text, context_analysis, sensitive_info)
                
                # Module 5: Risk Scoring
                risk_score = risk_engine.calculate_risk_score(features)
                risk_level, risk_icon = risk_engine.classify_risk_level(risk_score)
                
                # Module 6: Explainability
                explanations, recommendations = explainer.generate_explanations(
                    features, context_analysis, sensitive_info, combined_text
                )
                highlights = explainer.highlight_risky_text(combined_text, context_analysis, sensitive_info)
            
            except Exception as e:
                st.error(f"An error occurred during analysis: {str(e)}")
                st.info("💡 Tip: Make sure NLTK data is downloaded. Try restarting the app.")
                return
        
        # Display Results
        st.markdown("---")
        st.markdown("<h2 style='text-align: center;'>📊 Risk Analysis Results</h2>", unsafe_allow_html=True)
        
        # Risk Score Gauge
        col1, col2, col3 = st.columns([1, 2, 1])
        
        with col2:
            fig = go.Figure(go.Indicator(
                mode="gauge+number+delta",
                value=risk_score,
                domain={'x': [0, 1], 'y': [0, 1]},
                title={'text': f"Risk Score {risk_icon}"},
                delta={'reference': 50},
                gauge={
                    'axis': {'range': [None, 100]},
                    'bar': {'color': "darkred" if risk_score > 60 else "orange" if risk_score > 30 else "green"},
                    'steps': [
                        {'range': [0, 30], 'color': "lightgreen"},
                        {'range': [30, 60], 'color': "lightyellow"},
                        {'range': [60, 100], 'color': "lightcoral"}
                    ],
                    'threshold': {
                        'line': {'color': "red", 'width': 4},
                        'thickness': 0.75,
                        'value': 90
                    }
                }
            ))
            fig.update_layout(height=300)
            st.plotly_chart(fig, use_container_width=True)
            
            st.markdown(f"<h3 style='text-align: center;'>Risk Level: {risk_level} {risk_icon}</h3>", unsafe_allow_html=True)
        
        # Detailed Explanations
        st.markdown("### 🔍 Risk Breakdown")
        
        if explanations:
            for exp in explanations:
                severity_color = {"High": "🔴", "Medium": "🟡", "Low": "🟢"}
                with st.expander(f"{severity_color[exp['severity']]} {exp['type']} - {exp['severity']} Severity"):
                    st.write(f"**Reason:** {exp['reason']}")
                    st.write(f"**Impact:** {exp['impact']}")
        else:
            st.success("✅ No major risks detected!")
        
        # Recommendations
        st.markdown("### 💡 Safety Recommendations")
        for i, rec in enumerate(recommendations, 1):
            st.write(f"{i}. {rec}")
        
        # Feature Details (Expandable)
        with st.expander("📈 View Technical Details"):
            st.json(features)
            
            if sensitive_info:
                st.write("**Detected Sensitive Information:**")
                for info_type, count in sensitive_info.items():
                    st.write(f"- {info_type.title()}: {count} occurrence(s)")

if __name__ == "__main__":
    main()