use super::{RCV_BUFF_SIZE, buf, timeout::*};
use bytes::BytesMut;
use core::task::{
    Context,
    Poll::{self, Pending, Ready},
};
use std::{
    io::{ErrorKind, Result},
    marker::Unpin,
    pin::Pin,
    task::ready,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A future which will copy all data from a reader into a writer.
///
/// Created by the [`copy_into`] function, this future will resolve to the number of
/// bytes copied or an error if one happens.
///
/// [`copy_into`]: fn.copy_into.html
pub struct CopyInto<'a, R: ?Sized, W: ?Sized> {
    reader: &'a mut R,
    writer: &'a mut W,
    act: &'a Activity,
    read_done: bool,
    buf: BytesMut,
    pos: usize,
    cap: usize,
    amt: usize,
    name: String,
}

// No projections of Pin<&mut CopyInto> into Pin<&mut Field> are ever done.
impl<R: ?Sized, W: ?Sized> Unpin for CopyInto<'_, R, W> {}

// impl<'a, R: ?Sized, W: ?Sized> CopyInto<'a, R, W> {
impl<'a, R, W> CopyInto<'a, R, W>
where
    R: AsyncRead + ?Sized + Unpin,
    W: AsyncWrite + ?Sized + Unpin,
{
    pub fn new(reader: &'a mut R, writer: &'a mut W, act: &'a Activity, name: String) -> Self {
        CopyInto {
            reader,
            writer,
            act,
            read_done: false,
            buf: buf::pool().acquire(RCV_BUFF_SIZE),
            pos: 0,
            cap: 0,
            amt: 0,
            name,
        }
    }
}

impl<R, W> Future for CopyInto<'_, R, W>
where
    R: AsyncRead + ?Sized + Unpin,
    W: AsyncWrite + ?Sized + Unpin,
{
    type Output = Result<usize>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let this = &mut *self;
        this.act.touch();

        loop {
            let mut read_pending = false;
            if this.pos == this.cap && !this.read_done {
                let mut read_buf = ReadBuf::new(&mut this.buf);
                let _ready = Pin::new(&mut this.reader).poll_read(cx, &mut read_buf);
                log::debug!("{}, poll read {_ready:?}", this.name);
                let nread = read_buf.filled().len();
                this.pos = 0;
                this.cap = nread;
                match _ready {
                    Ready(Ok(())) => {
                        if nread == 0 {
                            this.read_done = true;
                        }
                    }
                    Pending => {
                        if nread > 0 {
                            read_pending = true;
                        } else {
                            return Pending;
                        }
                    }
                    Ready(Err(e)) => {
                        log::debug!("{}, poll read done, {e:?}", this.name);
                        if nread > 0 {
                            this.read_done = true;
                        } else {
                            return Ready(Err(e));
                        }
                    }
                }
            }

            // If our buffer has some data, let's write it out!
            while this.pos < this.cap {
                let _ready = Pin::new(&mut this.writer).poll_write(cx, &this.buf[this.pos..this.cap]);
                log::debug!("{}, poll write {_ready:?}", this.name);
                match ready!(_ready) {
                    Ok(n) => {
                        this.pos += n;
                        this.amt += n;
                        if n == 0 {
                            return Ready(Err(ErrorKind::WriteZero.into()));
                        }
                    }
                    Err(e) => {
                        log::debug!("{}, poll write done, {e:?}", this.name);
                        return Ready(Err(e));
                    }
                }
            }

            if this.pos == this.cap && this.read_done {
                let _ = ready!(Pin::new(&mut this.writer).poll_flush(cx))?;
                return Ready(Ok(this.amt));
            }

            if read_pending {
                return Pending;
            }
        }
    }
}

pub fn copy_into<'a, R, W>(r: &'a mut R, w: &'a mut W, act: &'a Activity, name: String) -> CopyInto<'a, R, W>
where
    R: AsyncRead + ?Sized + Unpin,
    W: AsyncWrite + ?Sized + Unpin,
{
    CopyInto::new(r, w, act, name)
}

impl<R: ?Sized, W: ?Sized> Drop for CopyInto<'_, R, W> {
    fn drop(&mut self) {
        let data = std::mem::replace(&mut self.buf, BytesMut::new());
        buf::pool().release(RCV_BUFF_SIZE, data);
    }
}
