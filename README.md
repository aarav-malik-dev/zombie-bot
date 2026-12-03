# Zombie Bot

Telegram video downloader bot. Fork it, add your own bot token, run it.

## Setup

1. Create a bot with @BotFather and copy its token.
2. Copy `.env.example` to `.env` and fill in the values:
   - `TELEGRAM_BOT_TOKEN` (required)
   - `MAIN_ADMIN_ID` (optional, your Telegram user ID. If blank, the first user to send `/start` becomes admin)
   - `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_STRING_SESSION` (optional, for uploads over 50 MB)
3. Install and run:

```bash
npm install
npm start
```

Never commit your `.env` file or share your tokens.
