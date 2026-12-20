package com.example.binderactivity;

import android.content.ComponentName;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

public final class EchoConnection implements ServiceConnection {
    public int lastReply;

    @Override
    public void onServiceConnected(ComponentName name, IBinder endpoint) {
        try {
            lastReply = roundTrip(endpoint, 35);
        } catch (RemoteException e) {
            throw new IllegalStateException(e);
        }
    }

    public static int roundTrip(IBinder endpoint, int request) throws RemoteException {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(EchoBinder.DESCRIPTOR);
            data.writeInt(request);
            if (!endpoint.transact(EchoBinder.TRANSACTION_MIX, data, reply, 0)) {
                throw new RemoteException("Owned echo transaction rejected");
            }
            reply.readException();
            return reply.readInt();
        } finally {
            reply.recycle();
            data.recycle();
        }
    }

    @Override
    public void onServiceDisconnected(ComponentName name) {
        lastReply = 0;
    }
}
