# Stage 1: Build React + Vite + Tailwind + Custom Interactive SVG Security Graph SPA
FROM node:22-alpine AS frontend-builder

WORKDIR /app/frontend
ENV NPM_CONFIG_UPDATE_NOTIFIER=false

COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

# Stage 2: Strictly Read-Only FastAPI Production Container (Zero GTI/Gemini Keys)
FROM python:3.13-slim AS runtime

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

# Install Python runtime dependencies only
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend + shared core domain layer + compiled SPA
COPY core/ ./core/
COPY backend/ ./backend/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

# Run as non-root user
RUN useradd --create-home --shell /usr/sbin/nologin appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8080

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers"]
