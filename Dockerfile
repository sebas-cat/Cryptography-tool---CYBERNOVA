FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
# Copy requirements first so the dependency layer is cached when only code changes.
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY core.py db.py api.py ./
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8000
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
