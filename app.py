# app.py

import streamlit as st
import pandas as pd
import json
from reglas_fraude import detectar_fraude

st.set_page_config(page_title="Detección de Fraude", page_icon="💳", layout="wide")

st.title("🔍 Detección de Fraude Basado en Reglas")
st.write("Se consideran 11 reglas aplicadas sobre transacciones en e-commerce.")

archivo = st.file_uploader("📤 Subir el archivo de transacciones (debe ser un csv)", type=["csv"])

if archivo:
    df_in = pd.read_csv(archivo)
    st.success(f"Archivo cargado correctamente ({len(df_in)} transacciones).")

    st.subheader("Vista previa")
    st.dataframe(df_in.head())

    if st.button("🚀 Ejecutar Detector de Fraude"):
        with st.spinner("Evaluando transacciones..."):
            df_out = detectar_fraude(df_in)

        st.subheader("📊 Resumen del análisis")
        total = len(df_out)
        fraud = df_out["es_fraude"].sum()
        pct = 100 * fraud / total

        col1, col2, col3 = st.columns(3)
        col1.metric("Transacciones", total)
        col2.metric("Fraudulentas", fraud)
        col3.metric("Porcentaje", f"{pct:.2f}%")

        st.bar_chart(df_out["es_fraude"].value_counts())

        st.subheader("🔎 Ejemplos de fraude detectado")
        st.dataframe(df_out[df_out["es_fraude"] == True].head(20))

        csv = df_out.to_csv(index=False).encode("utf-8")
        st.download_button("⬇️ Descargar resultados CSV", data=csv,
                           file_name="resultados_fraude.csv", mime="text/csv")

else:
    st.info("Subí un archivo para comenzar.")
