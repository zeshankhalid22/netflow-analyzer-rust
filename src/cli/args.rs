use clap::Parser;

#[derive(Parser, Debug)]
#[command(version, about)]
pub struct Args {
    #[arg(short, long, default_value_t = String::from("wlan0"))]
    pub interface: String,

    #[arg(short, long, default_value_t = 5)]
    pub count: u32,

    #[arg(short, long)]
    pub filter: Option<String>,

    #[arg(long, default_value = "both")]
    pub flow_view: String,
}
