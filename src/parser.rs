use crate::ast::Program;
use crate::span::Diagnostic;
use crate::token::Token;

pub fn parse(_tokens: &[Token]) -> Result<Program, Vec<Diagnostic>> {
    unimplemented!("parser::parse")
}
