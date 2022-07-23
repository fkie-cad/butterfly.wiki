In [a previous tutorial](https://github.com/fkie-cad/butterfly/wiki/First-steps:-Creating-a-minimal-FTP-fuzzer) we have seen how to construct a minimal FTP fuzzer.
However the fuzzer cannot load any inputs from a corpus directory
so this tutorial shows how to handle initial inputs with butterfly.
Normally LibAFLs `Input::from_file()` loads testcases by deserializing them with `serde` but manually creating
serialized data is too inconvenient for us since our inputs are not just plain `BytesInput`s.
It is much more convenient to store our inputs as pcap files and extract the invidiual
packets.

## Parsing pcaps
Recall that our input type is a list of `FTPCommand`s.
```rust
enum FTPCommand {
    USER(BytesInput),
    PASS(BytesInput),
    CWD(BytesInput),
    PASV,
    TYPE(u8, u8),
    LIST(Option<BytesInput>),
    QUIT,
}

struct FTPInput {
    packets: Vec<FTPCommand>
}
```

An Input type can create new instances of itself from pcaps by implementing
the trait `HasPcapRepresentation`. The argument to `from_pcap()` is a
capture object from the [pcap](https://crates.io/crates/pcap) crate, so we add
that to our dependencies list. Also, we use the [etherparse](https://crates.io/crates/etherparse)
crate to make parsing of network packets easier.

Thus we add the following dependencies to our fuzzer:

```toml
[dependencies]
pcap = "0.9"
etherparse = "0.11"
```

And implement the trait like this:

```rust
use pcap::{Capture, Offline};
use etherparse;

impl HasPcapRepresentation<FTPInput> for FTPInput {
    fn from_pcap(mut capture: Capture<Offline>) -> Result<FTPInput, Error> {
        // Packets extracted from pcap
        let mut packets = Vec::<FTPCommand>::new();
        // Port numbers of the command connection: (client port, server port)
        let mut command_connection = None;
        
        while let Ok(packet) = capture.next() {
            let packet = etherparse::PacketHeaders::from_ethernet_slice(&packet.data).unwrap();
            
            if let Some(etherparse::TransportHeader::Tcp(tcp)) = &packet.transport {
                let packet_ports = (tcp.source_port, tcp.destination_port);
                
                // Does the client make a connection to the server ?
                if tcp.syn && !tcp.ack {
                    // We only care about the first connection that is established as
                    // it is the command connection.
                    // All other connections are data connections which we don't care about.
                    if command_connection.is_none() {
                        command_connection = Some(packet_ports);
                    }
                }
                // Was the command connection closed ?
                else if tcp.fin || tcp.rst {
                    if Some(packet_ports) == command_connection {
                        break;
                    }
                }
                // Was data transferred ?
                else if packet.payload.len() > 4 {
                    if Some(packet_ports) == command_connection {
                        // First find the \r\n that terminates a command
                        let mut linebreak = 0;
                        while linebreak < packet.payload.len() - 1 {
                            if packet.payload[linebreak] == b'\r' && packet.payload[linebreak + 1] == b'\n' {
                                break;
                            }
                            linebreak += 1;
                        }
                        assert!(linebreak < packet.payload.len() - 1);
                        
                        // Then parse the command
                        let command = match &packet.payload[0..4] {
                            b"USER" => FTPCommand::USER(BytesInput::new(packet.payload[5..linebreak].to_vec())),
                            b"PASS" => FTPCommand::PASS(BytesInput::new(packet.payload[5..linebreak].to_vec())),
                            b"CWD " => FTPCommand::CWD(BytesInput::new(packet.payload[4..linebreak].to_vec())),
                            b"PASV" => FTPCommand::PASV,
                            b"TYPE" => {
                                if linebreak > 7 {
                                    FTPCommand::TYPE(packet.payload[5], packet.payload[7])
                                } else {
                                    FTPCommand::TYPE(packet.payload[5], b'N')
                                }
                            },
                            b"LIST" => {
                                if linebreak > 5 {
                                    FTPCommand::LIST(Some(BytesInput::new(packet.payload[5..linebreak].to_vec())))
                                } else {
                                    FTPCommand::LIST(None)
                                }
                            },
                            b"QUIT" => FTPCommand::QUIT,
                            // Ignore other commands:
                            _ => continue,
                        };
                        
                        packets.push(command);
                    }
                }
            }
        }
        
        Ok(FTPInput {
            packets
        })
    }
}
```

How you handle the contents of a packet capture is up to you.
The TCP parsing in this example is very rudimentary and could be improved a lot,
but that is out of scope for this tutorial.

Instead let's focus on the final piece of the puzzle.

## Loading pcaps
butterflys `load_pcaps()` method is an equivalent to LibAFLs `load_initial_inputs()` except
that it calls `Input::from_pcap()` instead of `Input::from_file()`.
It gets a directory name as an argument and scans the directory for files ending with ".pcap" or ".pcapng".
It can be invoked like this:

```rust
load_pcaps(&mut state, &mut fuzzer, &mut executor, &mut mgr, Path::new("pcaps")).unwrap();
```

Now all that is left to do is preparing the pcap files.

## Generating seeds
We can comfortably do that with our LightFTP setup in the [minimal_ftp_fuzzer](https://github.com/fkie-cad/butterfly/tree/main/examples/minimal_ftp_fuzzer) example by 

1. Starting our FTP server in the background: `./LightFTP/Source/Release/fftp fuzz.conf > /dev/null &`
2. Capturing on the loopback interface with wireshark
3. Running the GNU ftp client:
```
$ ftp -p 127.0.0.1 2121
220 LightFTP server ready
Name: anonymous
331 User anonymous OK. Password required
Password: 
230 User logged in, proceed.
Remote system type is UNIX.
Using binary mode to transfer files.
ftp> cd /
250 Requested file action okay, completed.
ftp> ls
227 Entering Passive Mode (127,0,0,1,235,201).
150 File status okay; about to open data connection.
drwxr-xr-x  2 961 960 60 Jul 14 17:18 dir
226 Transfer complete. Closing data connection.
ftp> quit
221
```
4. Exporting the captured data to a file


You can view the full source code for this tutorial in [the repository](https://github.com/fkie-cad/butterfly/tree/main/examples/minimal_ftp_fuzzer).