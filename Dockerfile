FROM python:3.5-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN python manage.py migrate
RUN python manage.py loaddata fixtures/*

EXPOSE 8000

CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]