package com.example.app;

public class Unsupported {
  public void flow() {
    Intent intent = getIntent();
    Class.forName("com.example.Hidden");
    Log.d("dbg", intent.toString());
  }
}