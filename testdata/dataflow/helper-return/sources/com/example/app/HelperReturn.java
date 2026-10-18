package com.example.app;

public class HelperReturn {
  public String readIntent() {
    Intent intent = getIntent();
    return intent.toString();
  }

  public void flow() {
    String payload = readIntent();
    Log.d("dbg", payload);
  }
}