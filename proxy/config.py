from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = "AegisLLM"
    app_port: int = 8000
    llm_backend_url: str = "http://localhost:11434/v1/chat/completions"
    llm_model: str = "llama3.2:3b"

    qdrant_host: str = "localhost"
    qdrant_port: int = 6333
    qdrant_collection: str = "jailbreak_patterns"

    vector_similarity_threshold: float = 0.78
    risk_block_threshold: float = 0.70
    log_file: str = "observability/logs/security_events.jsonl"

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
