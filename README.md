# CyberGuard — Multimodal Early Warning System (Publish-Ready Project)

## 1. Run Locally in VS Code
```bash
cd cyberguard-cloud-server
pip install -r requirements.txt
python server.py
```
Open `http://localhost:8000` in your browser:
- **01 Access Gate:** Any new user can register with an Email or Phone number and choose **User Safety Studio** or **Moderator Console**.
- **02 Moderator Console:** Live incident table, high-risk alert counters, and connected device monitor.
- **03 User Safety Studio:** Real-time safety score, ON/OFF cross-device toggle, category controls (Bullying, Hostile Emojis, Images/Memes/Video Captions, 18+ Adult Content), interactive text analyzer, and harassment reporting.

## 2. Automatic Background Protection in Social Apps
Load `cyberguard-extension-chromium` (in `chrome://extensions` -> Developer Mode -> Load unpacked) or `cyberguard-extension-firefox` (in `about:debugging` -> Load Temporary Add-on):
- Automatically scans **Instagram, Facebook, X (Twitter), YouTube, Reddit, TikTok, Discord, WhatsApp Web**, and all websites in the background.
- Shows an instant on-screen **pop-up warning toast** whenever harmful text, hostile emojis, flagged image/video captions, or 18+ content appears.
- Automatically blurs HIGH-risk items and 18+ media (click to reveal).

## 3. Publish Your Project Online (Free Hosting)
1. Upload `cyberguard-cloud-server` to a GitHub repository.
2. Create a free Web Service on **Render.com** or **Railway.app** using:
   - Build Command: `pip install -r requirements.txt`
   - Start Command: `gunicorn server:app`
3. Share your live `https://...` link so any new user can create an account, log in, and connect their browser extension.
