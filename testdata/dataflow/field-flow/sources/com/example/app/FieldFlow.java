package com.example.app;

public class FieldFlow {
  public void store() {
    Intent intent = getIntent();
    this.cached = intent.toString();
  }

  public void emit() {
    Log.d("dbg", this.cached);
  }
}