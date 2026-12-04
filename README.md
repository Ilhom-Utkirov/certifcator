# Certificate Taker

## First run

Create the admin account:

```bash
python3 certificate_taker.py --init-admin
```

## Start

```bash
python3 certificate_taker.py --web --host 0.0.0.0 --port 4997
```

Open locally: `http://127.0.0.1:4997`

Admin page: `http://127.0.0.1:4997/admin`

Accepted course links include:

- `https://edu.bsa.uz/learn-course/lesson?courseId=104&...`
- `https://edu.bsa.uz/course/startCourse/63`

The automation button starts the course (`Boshlash`) and then continues the course steps.

For a colleague on the same network, use this computer’s LAN address, for example:
`http://172.28.83.60:4997`

Press `Ctrl+C` to stop the service.
