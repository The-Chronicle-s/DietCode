# Ghost Paper — Demonstration Setup Guide

## 1. Run Repeatable Judge Attack Demo
```bash
python3 -m demo.judge_demo
```
Runs all 6 attack scenarios in an isolated temporary directory using synthetic accounts and synthetic questions. No real credentials or keys are exposed.

## 2. Run Live UI + Backend for Interactive Demo
- **Terminal 1 (Backend API Bridge):** `python3 -m api.server`
- **Terminal 2 (React Frontend):** `cd frontend && npm run dev`
- Open `http://127.0.0.1:5173`.

## 3. Run All Automated Test Suites
- **Python Backend + API Security Tests:** `python3 -m unittest discover -s tests -v`
- **Frontend Client + Playwright Browser E2E:** `node --test frontend/tests/client_security.test.mjs frontend/tests/e2e_browser.test.mjs`
- **Frontend Production Build:** `cd frontend && npm run build`
