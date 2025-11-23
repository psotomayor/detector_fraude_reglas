# reglas_fraude.py

import pandas as pd
from typing import Dict, Any, List


# CONFIGURACIÓN CALIBRADA PARA 4% DE FRAUDE REALISTA
DEFAULT_CONFIG = {
    # Regla 1 — importe alto
    "UMBRAL_IMPORTE": 800.0,

    # Regla 2 — velocidad en < 45 segundos
    "VENTANA_VELOCIDAD_SEG": 45,

    # Regla 4 — reuso tarjeta con distintos correos
    "VENTANA_REUSO_TARJETA_HORAS": 4,

    # Regla 7 — duplicados
    "VENTANA_DUP_MINUTOS": 3,

    # Regla 9 — dirección mulero
    "MAX_TARJETAS_POR_DIRECCION": 4,

    # Regla 5 — horarios raros
    "HORAS_RARAS": [0, 1, 2, 3, 4, 5],

    # Regla 10 — países de riesgo
    "PAISES_RIESGO": ["NG", "CN"],

    # Regla 6 — BINs riesgosos
    "BINS_RIESGO": ["670912", "601245"],

    # Umbral final de fraude
    "UMBRAL_REGLAS_FRAUDE": 2,

    # Regla 3 — Blacklist realista (10 correos)
    "EMAILS_BLACKLIST": [
        "fraudmaster@mail.com","stolen.access@gmail.com","billing.alerts@yahoo.com",
        "temp.credit@proton.me","shopfast001@mail.com","tempbuyer987@mail.com",
        "fakeaccount123@gmail.com","risky.user@mail.com","bot.purchase@mail.com",
        "fraudulent.purchase@mail.com"
    ],
    "IPS_BLACKLIST": [],
    "TARJETAS_BLACKLIST": [],
}


# ---------------------------------------------
# UTILIDADES
# ---------------------------------------------

def _preparar_timestamp(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["timestamp"] = pd.to_datetime(
        df["fecha"] + " " + df["hora"].astype(str) + ":00:00",
        errors="coerce"
    )
    df["bin"] = df["tarjeta_id"].astype(str).str[:6]
    return df


# ---------------------------------------------
# REGLAS INDIVIDUALES
# ---------------------------------------------

def _regla_importe_alto(df, cfg):
    return df["monto"] > cfg["UMBRAL_IMPORTE"]


def _regla_velocidad(df, cfg):
    df_sorted = df.sort_values(["tarjeta_id", "timestamp"])
    delta = df_sorted.groupby("tarjeta_id")["timestamp"].diff().dt.total_seconds()
    delta = delta.reindex(df.index)
    return (delta.notna()) & (delta <= cfg["VENTANA_VELOCIDAD_SEG"])


def _regla_blacklist(df, cfg):
    return df["email"].isin(cfg["EMAILS_BLACKLIST"])


def _regla_reuso_tarjeta(df, cfg):
    df_sorted = df.sort_values(["tarjeta_id", "timestamp"])
    prev_email = df_sorted.groupby("tarjeta_id")["email"].shift()
    prev_time = df_sorted.groupby("tarjeta_id")["timestamp"].shift()
    delta_h = (df_sorted["timestamp"] - prev_time).dt.total_seconds() / 3600
    cond = (prev_email.notna()) & (df_sorted["email"] != prev_email) & (delta_h <= cfg["VENTANA_REUSO_TARJETA_HORAS"])
    return cond.reindex(df.index)


def _regla_horario_raro(df, cfg):
    return df["hora"].isin(cfg["HORAS_RARAS"])


def _regla_bin_riesgo(df, cfg):
    return df["bin"].isin(cfg["BINS_RIESGO"])


def _regla_duplicados(df, cfg):
    df_sorted = df.sort_values(["tarjeta_id", "monto", "timestamp"])
    prev_time = df_sorted.groupby(["tarjeta_id", "monto"])["timestamp"].shift()
    delta_min = (df_sorted["timestamp"] - prev_time).dt.total_seconds() / 60
    cond = (delta_min.notna()) & (delta_min <= cfg["VENTANA_DUP_MINUTOS"])
    return cond.reindex(df.index)


def _regla_email_sospechoso(df):
    local = df["email"].str.split("@").str[0]
    return (local.str.count(r"[0-9]") >= 4) & (local.str.len() >= 10)


def _regla_direccion_reusada(df, cfg):
    tarjetas = df.groupby("direccion_envio")["tarjeta_id"].transform("nunique")
    return tarjetas > cfg["MAX_TARJETAS_POR_DIRECCION"]


def _regla_geoloc(df, cfg):
    return (df["pais_ip"].isin(cfg["PAISES_RIESGO"])) | (df["pais_ip"] != df["pais_envio"])


def _regla_hibrida(df, reglas):
    return (
        (reglas["high_amount"] & reglas["velocity"]) |
        (reglas["card_reuse"] & reglas["email_pattern"]) |
        (reglas["geolocation"] & reglas["high_amount"])
    )


# ---------------------------------------------
# MOTOR PRINCIPAL
# ---------------------------------------------

def detectar_fraude(df: pd.DataFrame, config: Dict[str, Any] = None) -> pd.DataFrame:
    cfg = DEFAULT_CONFIG.copy()
    if config:
        cfg.update(config)

    df = _preparar_timestamp(df)

    reglas = {}
    reglas["high_amount"] = _regla_importe_alto(df, cfg)
    reglas["velocity"] = _regla_velocidad(df, cfg)
    reglas["blacklist"] = _regla_blacklist(df, cfg)
    reglas["card_reuse"] = _regla_reuso_tarjeta(df, cfg)
    reglas["odd_hours"] = _regla_horario_raro(df, cfg)
    reglas["bin_risk"] = _regla_bin_riesgo(df, cfg)
    reglas["duplicate_tx"] = _regla_duplicados(df, cfg)
    reglas["email_pattern"] = _regla_email_sospechoso(df)
    reglas["address_reuse"] = _regla_direccion_reusada(df, cfg)
    reglas["geolocation"] = _regla_geoloc(df, cfg)
    reglas["hybrid"] = _regla_hibrida(df, reglas)

    df_out = df.copy()
    for k, v in reglas.items():
        df_out[f"rule_{k}"] = v.astype(bool)

    rule_cols = [c for c in df_out.columns if c.startswith("rule_")]
    df_out["num_reglas_activadas"] = df_out[rule_cols].sum(axis=1)
    df_out["es_fraude"] = df_out["num_reglas_activadas"] >= cfg["UMBRAL_REGLAS_FRAUDE"]

    return df_out
