package com.example.app;

public class Sanitized {
  public void flow() {
    Intent intent = getIntent();
    String safe = sanitize(intent.toString());
    Log.d("dbg", safe);
  }
}