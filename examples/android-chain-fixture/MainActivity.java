package org.workflow.chainfixture;
import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.widget.*;
import org.json.*;
import java.util.Locale;

/** Controlled local HTTP catalog through Android default proxy selection. */
public final class MainActivity extends Activity {
  @Override public void onCreate(Bundle state) {
    super.onCreate(state);
    LinearLayout page = new LinearLayout(this); page.setOrientation(LinearLayout.VERTICAL); page.setPadding(16,24,16,12);
    TextView title = new TextView(this); title.setText("Workflow catalog"); title.setTextSize(22); page.addView(title);
    EditText input = new EditText(this); input.setContentDescription("Catalog query"); input.setSingleLine(true);
    input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS); page.addView(input);
    TextView result = new TextView(this); result.setContentDescription("Catalog result"); result.setText("Ready"); result.setTextSize(14);
    Button reset = new Button(this); reset.setText("Reset query"); reset.setContentDescription("Reset query");
    reset.setOnClickListener(v -> {input.setText(""); result.setText("Ready"); input.requestFocus();}); page.addView(reset);
    Button submit = new Button(this); submit.setText("Search catalog"); submit.setContentDescription("Search catalog");
    submit.setOnClickListener(v -> {
      String query = input.getText().toString();
      result.setText("Loading");
      new Thread(() -> {
        String output;
        java.net.HttpURLConnection connection=null;
        try {
          String first=read("http://10.0.2.2:7345/api/select?q="+java.net.URLEncoder.encode(query,"UTF-8"));
          String selected=new JSONObject(first).getString("selection_id");
          output=read("http://10.0.2.2:7345/api/result?selection_id="+java.net.URLEncoder.encode(selected,"UTF-8"));
          new JSONObject(output); // Reject non-JSON transport output.
        } catch(Exception error){output="Network unavailable";}
        finally{if(connection!=null)connection.disconnect();}
        final String shown=output;runOnUiThread(() -> result.setText(shown));
      }).start();
    }); page.addView(submit); page.addView(result); setContentView(page); input.requestFocus();
  }
  private static String read(String address) throws Exception {
    java.net.HttpURLConnection connection=(java.net.HttpURLConnection)new java.net.URL(address).openConnection();
    try {
      connection.setConnectTimeout(5000);connection.setReadTimeout(5000);connection.setInstanceFollowRedirects(false);
      if(connection.getResponseCode()!=200)throw new java.io.IOException();
      java.io.InputStream stream=connection.getInputStream();java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();byte[] buffer=new byte[4096];int n;
      while((n=stream.read(buffer))!=-1){if(bytes.size()+n>65536)throw new java.io.IOException();bytes.write(buffer,0,n);}
      stream.close();return new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8);
    } finally { connection.disconnect(); }
  }
}
