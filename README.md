# SecureCore 8086 v2.0

A computer security and access control system written in 8086 assembly for EMU8086 (COAL project).

## Features

| Module | What it does | Access |
|---|---|---|
| Authentication | Login, logout, register (up to 5 users), unlock with Master PIN | Everyone |
| Password Analyzer | Counts character types, scores the password out of 5, gives suggestions | Everyone |
| Caesar Cipher | Encrypts and decrypts messages (shift 1–25, max 40 characters) | Normal User and Admin |
| Security Monitor | Shows login statistics and security status | Admin only |

- Passwords of registered users are stored only as 16-byte MD5 hashes.
- MD5 (RFC 1321) is implemented with 16-bit register pairs, since the 8086 has no 32-bit registers.
- The login system locks after 3 consecutive failed attempts.

## Requirements

- EMU8086 emulator (Windows)

## How to run

1. Clone this repository.
2. Open `SecureCore_MD5.asm` in EMU8086.
3. Click **emulate**, then **run**.

## Demo credentials

| Item | Value |
|---|---|
| Admin username | `admin` |
| Admin password | `admin123` |
| Master PIN | `8086` |

## Testing

| Test | Steps | Expected result |
|---|---|---|
| MD5 | Register a user with password `abc` | `900150983cd24fb0d6963f7d28e17f72` |
| Lockout | Enter a wrong password 3 times | System becomes LOCKED |
| Unlock | Authentication > Unlock, enter `8086` | System becomes ACTIVE |
| Access control | Open Security Monitor as Guest | ACCESS DENIED |
| Cipher | Log in, encrypt `Hello` with shift 3 | `Khoor` |

## Password strength rules

One point each for: 8 or more characters, an uppercase letter, a lowercase letter, a digit, and a special character.

| Condition | Rating |
|---|---|
| Fewer than 6 characters, or score 0–2 | WEAK |
| Score 3 | MEDIUM |
| Score 4 | STRONG |
| Score 5 | VERY STRONG |

## Limitations

This is an educational project and is not meant for real security use.

- Admin password and Master PIN are hardcoded in the source.
- MD5 is cryptographically broken, and no salt is used.
- Caesar cipher is trivial to break.
- Master PIN attempts are not limited.
- All users and statistics are kept in RAM and are lost on exit.
