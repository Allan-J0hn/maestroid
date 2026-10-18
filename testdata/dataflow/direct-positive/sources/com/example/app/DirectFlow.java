package com.example.app;

public class DirectFlow {
  public void send() {
    Intent intent = getIntent();
    Log.d("dbg", intent.toString());
  }
}