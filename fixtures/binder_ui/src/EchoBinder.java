package com.example.binderactivity;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

public final class EchoBinder extends Binder {
    static final String DESCRIPTOR = "com.example.binderactivity.IEcho";
    static final int TRANSACTION_MIX = IBinder.FIRST_CALL_TRANSACTION;

    public static int mix(int request) {
        return request + 7;
    }

    @Override
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
            throws RemoteException {
        if (code == INTERFACE_TRANSACTION) {
            reply.writeString(DESCRIPTOR);
            return true;
        }
        if (code != TRANSACTION_MIX) {
            return super.onTransact(code, data, reply, flags);
        }
        data.enforceInterface(DESCRIPTOR);
        int request = data.readInt();
        reply.writeNoException();
        reply.writeInt(mix(request));
        return true;
    }
}
