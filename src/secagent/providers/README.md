# AI providers

The initial provider adapter uses Microsoft Agent Framework with Google Gemini.

Configuration is read from GOOGLE_API_KEY and GOOGLE_MODEL. The API key is stored as a Pydantic SecretStr in application settings and is never displayed by the config command.

Provider integrations are isolated from the rest of the CLI. Non-AI commands remain usable when the Gemini API key is absent.
