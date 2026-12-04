use super::KB;
use bytes::BytesMut;
use core::task::{
    Context,
    Poll::{self, *},
};
use crossbeam_queue::ArrayQueue;
use std::{io::Error, pin::Pin, sync::OnceLock};
use tokio::io::{AsyncRead, ReadBuf};

const DEFAULT_BUF_SIZE: usize = 64 * KB;
const POOL_SIZE: usize = 128;

pub struct BufReader<R> {
    inner: R,
    buf: BytesMut,
    pos: usize,
    end: usize,
    eof: bool,
}

impl<R: AsyncRead + Unpin> BufReader<R> {
    pub fn new(inner: R) -> BufReader<R> {
        BufReader {
            inner,
            buf: pool().acquire(),
            pos: 0,
            end: 0,
            eof: false,
        }
    }

    #[allow(dead_code)]
    pub fn is_eof(&self) -> bool {
        self.eof
    }

    pub fn poll_fill_buf(&mut self, cx: &mut Context) -> Poll<Result<usize, Error>> {
        let mut total_read = 0usize;
        if !self.eof {
            if self.pos >= self.end {
                self.end = 0;
                self.pos = 0;
            }
            if self.pos > 0 {
                self.buf.copy_within(self.pos..self.end, 0);
                self.end = self.end - self.pos;
                self.pos = 0;
            }

            // 当 self.buf 本身已经是满的
            //（self.pos == 0 && self.end == self.buf.len()）时，
            // 返回 Ready(Ok(0)) 会被外层误判为 EOF。

            // 约定：只要真正读到内核 EOF，设置 self.eof = true 并返回 Ready(Ok(0))；
            // 而如果是因为缓冲区满导致本次 total_read == 0，要么在 decrypt_data
            // 里通过 self.reader.is_eof() 判断真 EOF，要么保证只有在
            // self.reader.len() < expect_len 时才调 poll_fill_buf（确保
            // self.buf 绝不可能是满的，前提是单帧长度不超过 self.buf.len()）
            while self.end < self.buf.len() {
                let mut read_buf = ReadBuf::new(&mut self.buf[self.end..]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                    Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            self.eof = true;
                            return Ready(Ok(0));
                        }

                        self.end += n;
                        total_read += n;
                    }
                    Ready(Err(e)) => {
                        return Ready(Err(e));
                    }
                    Pending => {
                        return Pending;
                    }
                }
            }
        }

        Ready(Ok(total_read))
    }

    pub fn buffer(&mut self) -> &mut [u8] {
        &mut self.buf[self.pos..self.end]
    }

    pub fn len(&self) -> usize {
        self.end - self.pos
    }

    pub fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.end);
    }
}

impl<R> Drop for BufReader<R> {
    fn drop(&mut self) {
        let data = std::mem::replace(&mut self.buf, BytesMut::new());
        pool().release(data);
    }
}

pub struct BufferPool {
    queue: ArrayQueue<BytesMut>,
}

impl BufferPool {
    fn new() -> Self {
        let queue = ArrayQueue::new(POOL_SIZE);
        for _ in 0..POOL_SIZE / 2 {
            let buf = BytesMut::zeroed(DEFAULT_BUF_SIZE);
            let _ = queue.push(buf);
        }
        Self { queue }
    }

    pub fn acquire(&self) -> BytesMut {
        self.queue.pop().unwrap_or_else(|| BytesMut::zeroed(DEFAULT_BUF_SIZE))
    }

    pub fn release(&self, buf: BytesMut) {
        if buf.len() != DEFAULT_BUF_SIZE || self.queue.len() > POOL_SIZE {
            return;
        }
        let _ = self.queue.push(buf);
    }
}

static GLOBAL_POOL: OnceLock<BufferPool> = OnceLock::new();

pub fn pool() -> &'static BufferPool {
    GLOBAL_POOL.get_or_init(BufferPool::new)
}
