# Ghost Paper — Frontend Setup & Execution Instructions

## 1. Prerequisites
- Python 3.10+ (for the backend API bridge `api/server.py`)
- Node.js 18+ / npm (for the React + Vite frontend)

## 2. Running Locally
1. **Start the Backend API Bridge (Terminal 1):**
   ```bash
   python3 -m api.server
   ```
   The API listens on `http://127.0.0.1:8000` and prints the local development TOTP secret for `admin_1` at startup.
2. **Start the Frontend Dev Server (Terminal 2):**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   Open `http://127.0.0.1:5173`. Vite proxies `/api/*` and `/health` to `http://127.0.0.1:8000`.
3. **Production Build:**
   ```bash
   cd frontend && npm run build
   ```

## 3. Verification
Run the full backend + API integration test suite:
```bash
python3 -m unittest discover -s tests -v
```
