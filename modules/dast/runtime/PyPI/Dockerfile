FROM python:3.12-slim
WORKDIR /app
# Build context is the repo root (see ../docker-compose.yml) so this can also pull in the
# dashboard, which lives outside PyPI/ — see dashboard/main.py's PyPI.backend.app.* imports.
COPY PyPI/requirements.txt PyPI/requirements.txt
RUN pip install --no-cache-dir -r PyPI/requirements.txt
COPY PyPI/backend PyPI/backend
COPY PyPI/dast PyPI/dast
COPY dashboard dashboard
COPY dast_common dast_common
# Real analysis output is bind-mounted here at runtime (see ../docker-compose.yml); this just
# makes the path exist for a bare `docker run` without the compose volume.
RUN mkdir -p /app/data
EXPOSE 8000
CMD ["uvicorn", "dashboard.main:app", "--host", "0.0.0.0", "--port", "8000"]
