# One image for the dashboard, the command line and the mock GRC API.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    STREAMLIT_SERVER_ADDRESS=0.0.0.0
WORKDIR /app

# Packages first: they change rarely, so Docker reuses this step.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Only what the program needs. Passwords, certificates and raw lab alerts are never copied.
COPY config.yaml dashboard.py mock_grc.py ./
COPY .streamlit .streamlit
COPY blueteam blueteam
COPY tests tests
COPY data/mock data/mock
COPY data/samples data/samples
COPY docker/demo.sh docker/demo.sh

# The program does not run as root, and can only write in data/out.
RUN useradd --create-home app && mkdir -p data/out && chown app data/out
USER app

EXPOSE 8501 8100
CMD ["sh", "docker/demo.sh"]
