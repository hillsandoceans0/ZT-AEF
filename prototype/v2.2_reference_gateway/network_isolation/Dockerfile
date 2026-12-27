FROM python:3.12-slim
RUN pip install --no-cache-dir \
    cryptography==44.0.2 \
    'PyJWT[crypto]==2.10.1' \
    boto3==1.37.38 \
    'psycopg[binary]==3.2.6'
WORKDIR /app
