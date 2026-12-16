# Secure Login System

A simple and secure login web app built with Python (Flask) and SQLite.

## Features
- User registration and login
- Passwords hashed with bcrypt (plain passwords are never saved)
- Input validation for username and password
- SQL injection protection using parameterized queries
- Session management with logout (expires after 15 minutes of no activity)
- Optional Two-Factor Authentication (2FA) using Google Authenticator
- CSRF protection on all forms
- Rate limiting: 10 form submissions per IP address in 15 minutes
- Security headers
- Error handling and logging (`app.log`)

## Technologies Used
| Part | Tool |
|---|---|
| Language | Python 3 |
| Web framework | Flask |
| Database | SQLite |
| Password hashing | bcrypt |
| 2FA | pyotp |

## Project Files
| File | Purpose |
|---|---|
| `app.py` | Main application code |
| `requirements.txt` | Required libraries (flask, bcrypt, pyotp) |
| `README.md` | Project documentation |
| `users.db` | User database (created automatically) |
| `app.log` | Log file (created automatically) |

## How to Run
1. Install Python 3.
2. Open a terminal in the project folder.
3. Install the libraries:

       python -m pip install flask bcrypt pyotp

4. Start the app:

       python app.py

5. Open http://127.0.0.1:5000 in your browser.

## How to Use
1. **Register** with a username (3-20 letters, numbers or _) and a password
   (8-72 characters, with at least one letter and one number).
2. **Login** with the same details.
3. Click **Turn on 2FA**, add the setup key in Google Authenticator and enter the 6-digit code.
4. **Logout**, then login again. The app now asks for the 2FA code.

## Test Cases
| Test | Expected Result |
|---|---|
| Register with password `abc` | Rejected |
| Register an existing username | "Username already taken." |
| Login with a wrong password | "Wrong username or password." |
| Login with username `' OR 1=1 --` | Login fails |
| Open `/dashboard` without login | Redirects to login page |
| Submit forms more than 10 times in 15 minutes | Blocked (error 429) |

Restart the app to reset the rate limit while testing.

## Limitations and Future Improvements
This project is a local demo. For a real website:
- Use HTTPS and a production server
- Set a permanent `SECRET_KEY` environment variable
- Encrypt the stored 2FA secrets
- Add password reset and 2FA recovery codes
- 
