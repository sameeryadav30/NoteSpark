# NoteSpark / StudySync — Full-Stack Launch Package

Is folder me aapka complete **Frontend + Node.js/Express Backend** hai jo Real Email OTP Verification, Gemini AI Proxy, Judge0 Compiler Proxy, aur User-Isolated Interview Recordings support karta hai.

## 1. Localhost Par Kaise Chalayein (Step-by-Step)
1. **Node.js (v18+)** install hona chahiye (`node -v` se check karein).
2. Is folder me terminal kholein aur chalayein:
   ```bash
   npm install
   cp .env.example .env
   ```
   *(Windows par seedha `start-localhost.bat` par double-click bhi kar sakte hain!)*
3. Server start karein:
   ```bash
   npm start
   ```
4. Browser me kholein: **http://localhost:3000**

## 2. Real Email OTP Kaise Chalu Karein (`.env` me)
- `.env` file me apna Gmail + **Google App Password** (16-digit) daalein:
  ```env
  SMTP_HOST=smtp.gmail.com
  SMTP_PORT=587
  SMTP_USER=your_email@gmail.com
  SMTP_PASS=your_16_char_app_password
  ```
- Agar `SMTP_USER` / `SMTP_PASS` blank chhoda hai, toh testing ke liye 6-digit OTP aapke **server terminal** me print ho jayega!

## 3. Real Gemini AI & Judge0 Compiler Kaise Chalu Karein
- `.env` me `GEMINI_API_KEY=...` add karein (Google AI Studio se key milti hai). Key sirf backend par rehti hai, frontend me expose nahi hoti.
- `.env` me `JUDGE0_API_URL=https://ce.judge0.com` (ya RapidAPI Judge0 key) add karein.

## 4. Internet Par Live Launch (Free/Low-Cost)
- **Render.com** ya **Railway.app** par is folder ko push karein:
  - Build Command: `npm install`
  - Start Command: `npm start`
  - Environment Variables me `.env` wali keys daal dein.
- HTTPS automatically mil jayega, jisse Camera/Mic permissions bina kisi refresh ke smoothly chalengi.
