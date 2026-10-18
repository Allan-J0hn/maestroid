package com.example.app;

public class HelperSink {
  public void emit(String payload) {
    Log.d("dbg", payload);
  }

  public void flow() {
    Intent intent = getIntent();
    emit(intent.toString());
  }
}