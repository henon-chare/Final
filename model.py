#!/usr/bin/env python3
import os
import re
import math
import logging
import random
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import Dataset, DataLoader, TensorDataset
from torch.optim import AdamW
from transformers import AutoTokenizer
from collections import Counter
from dataclasses import dataclass
from typing import List, Dict

try:
    import pandas as pd
except ImportError:
    pd = None

try:
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report, accuracy_score
except ImportError:
    train_test_split = None
    classification_report = None
    accuracy_score = None

try:
    from tqdm import tqdm
except ImportError:
    def tqdm(iterable, **_kwargs):
        return iterable

# --- Config ---
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

@dataclass
class Config:
    vocab_size: int = 30522
    embedding_dim: int = 128
    hidden_dim: int = 128
    num_layers: int = 2
    bidirectional: bool = True
    num_labels: int = 8  # Must match len(BILSTM_CLASS_LABELS)
    max_length: int = 128
    batch_size: int = 128
    epochs: int = 10
    lr: float = 1e-3
    device: str = "cpu"
    feature_vector_size: int = 15 
    model_path: str = "log_classifier_checkpoint.pth"


# --- Integration contract (used by detection.py / API) ---
# Class index i in the model output corresponds to BILSTM_CLASS_LABELS[i].
BILSTM_CLASS_LABELS = (
    "Normal",
    "Injection",
    "XSS",
    "PathTraversal",
    "AuthFailure",
    "SSRF",
    "CommandInjection",
    "Scanner",
)

# Map each training class to OWASP Top 10-style IDs used across CyberGuard.
BILSTM_CLASS_TO_OWASP = {
    "Normal": "Benign",
    "Injection": "A03-Injection",
    "XSS": "A03-Injection",
    "PathTraversal": "A01-BrokenAccessControl",
    "AuthFailure": "A07-IdentificationAuthFailures",
    "SSRF": "A10-ServerSideRequestForgery",
    "CommandInjection": "A03-Injection",
    "Scanner": "A05-SecurityMisconfiguration",
}


def assert_label_contract(config: Config) -> None:
    if len(BILSTM_CLASS_LABELS) != config.num_labels:
        raise ValueError(
            f"BILSTM_CLASS_LABELS length ({len(BILSTM_CLASS_LABELS)}) must equal "
            f"Config.num_labels ({config.num_labels})"
        )


# --- 1. Feature Engineering (Robust) ---

def extract_log_features(log_entry: str, ip_frequency: float = 0.0) -> np.ndarray:
    if not log_entry: return np.zeros(Config.feature_vector_size, dtype=np.float32)
    text = log_entry.lower()
    features = []
    
    # Lexical features
    features.append(len(log_entry))
    features.append(text.count("'")); features.append(text.count("<")); features.append(text.count(">"))
    features.append(text.count("--")); features.append(text.count("../"))
    
    # Method detection (Robust to missing method)
    is_get = 1 if "get " in text[:10] else 0
    is_post = 1 if "post " in text[:10] else 0
    is_other = 1 if (is_get == 0 and is_post == 0) else 0
    features.extend([is_get, is_post, is_other])
    
    # --- IMPROVED STATUS CODE DETECTION ---
    # Matches status code with space, quote, or end of string
    status_200 = 1 if re.search(r'[\s" ]200([\s" ]|$)', text) else 0
    status_404 = 1 if re.search(r'[\s" ]404([\s" ]|$)', text) else 0
    status_500 = 1 if re.search(r'[\s" ]500([\s" ]|$)', text) else 0
    status_401 = 1 if re.search(r'[\s" ]401([\s" ]|$)', text) else 0
    
    # Default Logic: If no status found, assume 200 (Normal)
    if (status_200 + status_404 + status_500 + status_401) == 0:
        status_200 = 1
        
    features.extend([status_200, status_404, status_500, status_401])
    features.append(ip_frequency)
    
    # Entropy
    prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
    entropy = -sum([p * math.log(p) / math.log(2.0) for p in prob]) if text else 0
    features.append(entropy)
    
    return np.array(features, dtype=np.float32)

# --- 2. Model ---

class BiLSTMClassifier(nn.Module):
    def __init__(self, config: Config):
        super().__init__()
        self.embedding = nn.Embedding(config.vocab_size, config.embedding_dim)
        self.lstm = nn.LSTM(config.embedding_dim, config.hidden_dim, 
                           num_layers=config.num_layers, bidirectional=config.bidirectional,
                           batch_first=True, dropout=0.3)
        self.feature_projector = nn.Sequential(nn.Linear(config.feature_vector_size, 64), nn.ReLU(), nn.Dropout(0.3))
        lstm_out = config.hidden_dim * 2 if config.bidirectional else config.hidden_dim
        self.classifier = nn.Sequential(nn.Linear(lstm_out + 64, 128), nn.ReLU(), nn.Dropout(0.3), nn.Linear(128, config.num_labels))

    def forward(self, ids, feats):
        emb = self.embedding(ids)
        lstm_out, _ = self.lstm(emb)
        hidden = lstm_out[:, -1, :]
        feat_proj = self.feature_projector(feats)
        return self.classifier(torch.cat([hidden, feat_proj], dim=1))

# --- 3. Data Loading ---

def load_and_preprocess(csic_path, cic_path, tokenizer, max_length):
    if pd is None:
        raise ImportError("pandas is required for training data preprocessing")

    texts = []
    labels = []
    
    # Label Map:
    # 0: Normal, 1: Injection(SQLi), 2: XSS, 3: PathTraversal
    # 4: AuthFailure(Brute), 5: SSRF, 6: CommandInjection, 7: Scanner/Probe

    # --- 1. Load CSIC ---
    try:
        logger.info(f"Loading CSIC: {csic_path}")
        df = pd.read_csv(csic_path)
        method_col = next((c for c in df.columns if 'method' in c.lower()), 'GET')
        url_col = next((c for c in df.columns if 'url' in c.lower() or 'path' in c.lower()), None)
        label_col = next((c for c in df.columns if 'class' in c.lower() or 'label' in c.lower()), df.columns[-1])

        for _, row in df.iterrows():
            log_str = f'{row.get(method_col, "GET")} {row.get(url_col, "/")} HTTP/1.1" 200'
            label_raw = str(row.get(label_col, 'normal')).lower()
            lbl = 0
            if 'anomalous' in label_raw or 'sql' in label_raw: lbl = 1
            texts.append(log_str); labels.append(lbl)
    except Exception as e: logger.warning(f"CSIC Error: {e}")

    # --- 2. Load CIC ---
    try:
        logger.info(f"Loading CIC (Sampling 500k rows)...")
        df_sample = pd.read_csv(cic_path, nrows=500000)
        df_sample.columns = [c.strip() for c in df_sample.columns]
        
        if 'Label' in df_sample.columns:
            attacks = df_sample[df_sample['Label'] != 'BENIGN']
            benign = df_sample[df_sample['Label'] == 'BENIGN']
            
            if len(attacks) > 0:
                benign_limit = len(attacks) * 2
                benign_sample = benign.sample(n=min(len(benign), benign_limit), random_state=42)
                df_filtered = pd.concat([attacks, benign_sample])
                logger.info(f"CIC Sample: {len(df_filtered)} rows")
                
                for _, row in df_filtered.iterrows():
                    label_raw = str(row['Label']).lower()
                    lbl = 0; log_str = ""
                    if 'benign' in label_raw: log_str = 'GET /index.html HTTP/1.1" 200'; lbl = 0
                    elif 'brute' in label_raw: log_str = 'POST /login HTTP/1.1" 401'; lbl = 4
                    elif 'web attack' in label_raw: log_str = 'GET /search?q=\' OR 1=1-- HTTP/1.1" 500'; lbl = 1
                    if log_str: texts.append(log_str); labels.append(lbl)
    except Exception as e: logger.warning(f"CIC Error: {e}")

    # --- 3. Synthetic Safety Net (Expanded OWASP) ---
    logger.info("Injecting Expanded Synthetic Safety Net...")
    for _ in range(1000):
        # 0: Normal (including weird paths without status codes to fix user issue)
        texts.append("GET /index.html HTTP/1.1\" 200"); labels.append(0)
        texts.append("google.com"); labels.append(0) # Domain only -> Normal
        texts.append("GET /secure_area HTTP/1.1\" 200"); labels.append(0) # Weird path but 200 OK
        
        # 1: SQL Injection
        texts.append("GET /?id=' OR 1=1-- HTTP/1.1\" 500"); labels.append(1)
        texts.append("GET /search?q='; DROP TABLE users;-- HTTP/1.1\" 500"); labels.append(1)
        
        # 2: XSS (Cross-Site Scripting)
        texts.append("GET /search?q=<script>alert(1)</script> HTTP/1.1\" 200"); labels.append(2)
        texts.append("GET /page?msg=<img src=x onerror=alert(1)> HTTP/1.1\" 200"); labels.append(2)
        texts.append("GET /input?data=javascript:alert(1) HTTP/1.1\" 200"); labels.append(2)
        
        # 3: Path Traversal
        texts.append("GET /view?file=../../etc/passwd HTTP/1.1\" 200"); labels.append(3)
        texts.append("GET /static/../../../boot.ini HTTP/1.1\" 200"); labels.append(3)
        
        # 4: Auth Failure (Single instance)
        texts.append("POST /login HTTP/1.1\" 401"); labels.append(4)
        texts.append("POST /admin/login HTTP/1.1\" 401"); labels.append(4)
        
        # 5: SSRF (Server-Side Request Forgery)
        texts.append("GET /fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1\" 200"); labels.append(5)
        texts.append("GET /proxy?dest=http://localhost:8080/admin HTTP/1.1\" 200"); labels.append(5)
        
        # 6: Command Injection
        texts.append("GET /ping?ip=127.0.0.1;cat /etc/passwd HTTP/1.1\" 200"); labels.append(6)
        texts.append("GET /exec?cmd=ls -la | grep root HTTP/1.1\" 200"); labels.append(6)
        texts.append("GET /run?file=test.txt && whoami HTTP/1.1\" 200"); labels.append(6)
        
        # 7: Scanner / Probing (Generic suspicious probing without specific payload)
        texts.append("GET /admin/config.php HTTP/1.1\" 404"); labels.append(7)
        texts.append("GET /phpmyadmin/setup.php HTTP/1.1\" 404"); labels.append(7)
        texts.append("GET /wp-login.php HTTP/1.1\" 200"); labels.append(7)
        texts.append("HEAD / HTTP/1.1\" 200"); labels.append(7)

    logger.info(f"Total samples: {len(texts)}")

    # --- 4. PRE-TOKENIZATION ---
    logger.info("Tokenizing all data...")
    
    encodings = tokenizer(texts, truncation=True, padding='max_length', max_length=max_length, return_tensors='pt')
    input_ids = encodings['input_ids']
    
    feats = []
    for t in tqdm(texts, desc="Extracting Features"): 
        feats.append(extract_log_features(t))
    log_features = torch.tensor(np.array(feats), dtype=torch.float)
    
    labels_tensor = torch.tensor(labels, dtype=torch.long)
    
    return input_ids, log_features, labels_tensor

# --- 4. Checkpointing Logic ---

def save_checkpoint(epoch, model, optimizer, loss, path):
    torch.save({
        'epoch': epoch,
        'model_state_dict': model.state_dict(),
        'optimizer_state_dict': optimizer.state_dict(),
        'loss': loss,
    }, path)
    logger.info(f"✅ Checkpoint saved at Epoch {epoch}.")

def load_checkpoint(model, optimizer, path):
    if os.path.exists(path):
        logger.info(f"Found checkpoint at {path}. Resuming training automatically...")
        checkpoint = torch.load(path)
        model.load_state_dict(checkpoint['model_state_dict'])
        optimizer.load_state_dict(checkpoint['optimizer_state_dict'])
        start_epoch = checkpoint['epoch']
        logger.info(f"Resuming from Epoch {start_epoch}...")
        return model, optimizer, start_epoch
    
    logger.info("No checkpoint found. Starting fresh training.")
    return model, optimizer, 0

# --- 5. Interactive Testing (Stateful Brute Force Logic) ---

def interactive_test_loop(model, tokenizer, config):
    model.eval()
    # Expanded Labels
    label_names = ['Normal', 'Injection', 'XSS', 'PathTraversal', 'AuthFailure', 'SSRF', 'CommandInjection', 'Scanner']
    
    print("\n" + "="*50)
    print("🧪 INTERACTIVE TESTING MODE")
    print("Type a log entry to classify it.")
    print("Type 'quit' or 'exit' to stop.")
    print("="*50 + "\n")
    
    # State for Brute Force Detection
    failure_count = 0
    brute_force_threshold = 3

    while True:
        try:
            user_input = input("Enter Log > ").strip()
            
            if user_input.lower() in ['quit', 'exit']:
                print("Exiting testing mode.")
                break
            
            if not user_input:
                continue

            # 1. Tokenize Input
            encoding = tokenizer(user_input, truncation=True, padding='max_length', 
                                 max_length=config.max_length, return_tensors='pt')
            input_ids = encoding['input_ids'].to(config.device)
            
            # 2. Extract Features
            feats = extract_log_features(user_input)
            feats_tensor = torch.tensor(feats).unsqueeze(0).to(config.device)
            
            # 3. Predict
            with torch.no_grad():
                logits = model(input_ids, feats_tensor)
                pred_idx = torch.argmax(logits, dim=1).item()
                
            prediction_label = label_names[pred_idx]
            
            # --- 4. Business Logic: Brute Force Threshold ---
            if pred_idx == 4: # Index 4 is AuthFailure
                failure_count += 1
                print(f" -> Prediction: {prediction_label} (Attempt {failure_count}/{brute_force_threshold})")
                if failure_count >= brute_force_threshold:
                    print("\n" + "!"*40)
                    print("⚠️  ALERT: BRUTE FORCE ATTACK DETECTED")
                    print(f"   Detected {failure_count} consecutive failures.")
                    print("!"*40 + "\n")
            else:
                # Reset counter if we get a non-failure request
                if failure_count > 0:
                    failure_count = 0 # Reset on success or other event
                print(f" -> Prediction: {prediction_label}")
            
        except KeyboardInterrupt:
            print("\nExiting testing mode.")
            break
        except Exception as e:
            logger.error(f"Error during prediction: {e}")

# --- 6. Main ---

def main():
    if train_test_split is None or classification_report is None or accuracy_score is None:
        raise ImportError("scikit-learn is required for training and evaluation")

    config = Config()
    assert_label_contract(config)
    tokenizer = AutoTokenizer.from_pretrained("distilbert-base-uncased")
    
    # 1. Load Data
    csic_path = "/home/hunter/Final_P/cyberguard/test14/csic_database.csv"
    cic_path = "/home/hunter/Final_P/cyberguard/test14/MachineLearningCVE.csv"
    
    input_ids, log_features, labels = load_and_preprocess(csic_path, cic_path, tokenizer, config.max_length)
    
    # 2. Split
    indices = np.arange(len(labels))
    train_idx, test_idx = train_test_split(indices, test_size=0.2, random_state=42)
    
    train_dataset = TensorDataset(input_ids[train_idx], log_features[train_idx], labels[train_idx])
    test_dataset = TensorDataset(input_ids[test_idx], log_features[test_idx], labels[test_idx])
    
    train_loader = DataLoader(train_dataset, batch_size=config.batch_size, shuffle=True)
    test_loader = DataLoader(test_dataset, batch_size=config.batch_size)
    
    # 3. Model Setup
    model = BiLSTMClassifier(config).to(config.device)
    optimizer = AdamW(model.parameters(), lr=config.lr)
    criterion = nn.CrossEntropyLoss()
    
    # 4. Resume Logic
    model, optimizer, start_epoch = load_checkpoint(model, optimizer, config.model_path)
    
    # 5. Train
    logger.info("Starting Training...")
    for epoch in range(start_epoch, config.epochs):
        model.train()
        total_loss = 0
        
        progress = tqdm(train_loader, desc=f"Epoch {epoch+1}/{config.epochs}")
        for batch in progress:
            ids = batch[0].to(config.device)
            feats = batch[1].to(config.device)
            lbls = batch[2].to(config.device)
            
            optimizer.zero_grad()
            outputs = model(ids, feats)
            loss = criterion(outputs, lbls)
            loss.backward()
            optimizer.step()
            
            total_loss += loss.item()
            progress.set_postfix({'loss': loss.item()})
            
        logger.info(f"Epoch {epoch+1} Complete. Avg Loss: {total_loss/len(train_loader):.4f}")
        save_checkpoint(epoch+1, model, optimizer, total_loss, config.model_path)

    # 6. Evaluate
    logger.info("Evaluating on Test Set...")
    model.eval()
    preds, true = [], []
    with torch.no_grad():
        for batch in test_loader:
            ids = batch[0].to(config.device)
            feats = batch[1].to(config.device)
            outputs = model(ids, feats)
            preds.extend(torch.argmax(outputs, dim=1).cpu().numpy())
            true.extend(batch[2].numpy())
            
    print(f"\nAccuracy: {accuracy_score(true, preds)*100:.2f}%")
    print(classification_report(true, preds, target_names=[
        'Normal', 'Injection', 'XSS', 'PathTraversal', 'AuthFailure', 'SSRF', 'CommandInjection', 'Scanner'
    ]))

    # 7. Start Interactive Testing
    # interactive_test_loop(model, tokenizer, config)

if __name__ == "__main__":
    main()