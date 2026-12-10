FROM cgr.dev/chainguard/python@sha256:d3a936559d7eb2e065acf7922094f2e256655cd72876527ed9603ee7398f3626 AS build
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --target /tmp/deps -r requirements.txt

FROM cgr.dev/chainguard/python@sha256:f6d8571ccb3fb485211881399211d4d510cfc885d63950fc1400bc7d1b905685
WORKDIR /app
COPY --from=build /tmp/deps /deps
COPY app.py .
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/deps
USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["/usr/bin/python"]
CMD ["-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
