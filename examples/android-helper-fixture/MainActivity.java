package org.workflow.helperfixture;

import android.app.Activity;
import android.app.Service;
import android.content.*;
import android.os.*;
import android.util.Log;
import android.widget.*;

/** Local controlled IPC/log evidence fixture. No network or external data. */
public class MainActivity extends Activity {
    Messenger worker;
    TextView result;
    int sequence;
    boolean bound;
    final Messenger reply = new Messenger(new Handler(Looper.getMainLooper()) {
        public void handleMessage(Message msg) {
            String value = msg.getData().getString("result");
            Log.i("WorkflowFixture", "main private-result " + value);
            result.setText(value);
        }
    });
    final ServiceConnection connection = new ServiceConnection() {
        public void onServiceConnected(ComponentName name, IBinder service) {
            worker = new Messenger(service);
            result.setText("Worker connected");
        }
        public void onServiceDisconnected(ComponentName name) {
            worker = null;
            result.setText("Worker disconnected");
        }
    };
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(28,50,28,28);
        result = new TextView(this); result.setText("Worker absent");
        result.setContentDescription("Helper result"); result.setTextSize(22);
        layout.addView(result);
        button(layout,"Connect worker",() -> {
            if (!bound) bound = bindService(new Intent(this,WorkerService.class),connection,BIND_AUTO_CREATE);
        });
        button(layout,"Run helper operation",() -> send(1));
        button(layout,"Restart worker",() -> send(2));
        setContentView(layout);
    }
    void button(LinearLayout layout,String label,Runnable action) {
        Button button=new Button(this);button.setText(label);button.setContentDescription(label);
        button.setOnClickListener(v -> action.run());layout.addView(button);
    }
    void send(int kind) {
        if(worker==null){result.setText("Worker unavailable");return;}
        Message msg=Message.obtain(null,kind,++sequence,0);msg.replyTo=reply;
        Log.i("WorkflowFixture","main private-request " + sequence);
        try{worker.send(msg);}catch(RemoteException e){result.setText("Delivery uncertain");}
    }
    public void onDestroy(){if(bound)unbindService(connection);super.onDestroy();}
    public static class WorkerService extends Service {
        final Messenger receiver=new Messenger(new Handler(Looper.getMainLooper()) {
            public void handleMessage(Message msg) {
                if(msg.what==2){android.os.Process.killProcess(android.os.Process.myPid());return;}
                String value="Worker result " + msg.arg1;
                Log.i("WorkflowFixture","worker private-operation " + value);
                Message response=Message.obtain(null,1);Bundle data=new Bundle();data.putString("result",value);response.setData(data);
                try{msg.replyTo.send(response);}catch(RemoteException ignored){}
            }
        });
        public IBinder onBind(Intent intent){return receiver.getBinder();}
    }
}
