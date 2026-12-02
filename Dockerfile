FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py index.html create_admin.py ./
RUN useradd --create-home --uid 10001 budgetlite && mkdir -p /data && chown -R budgetlite:budgetlite /app /data
USER budgetlite
ENV BUDGETLITE_DB=/data/budgetlite.sqlite3 HOST=0.0.0.0 PORT=8000 COOKIE_SECURE=true
EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
