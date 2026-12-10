FROM python:3.13-slim-trixie AS build
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --target /deps -r requirements.txt

FROM gcr.io/distroless/python3-debian13:nonroot
WORKDIR /app
COPY --from=build /deps /deps
COPY app.py .
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/deps
USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["/usr/bin/python3"]
CMD ["-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
